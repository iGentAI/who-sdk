use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use crate::error::{Result, WhoError};
use crate::types::{MailboxKeys, StoreState};

pub trait WhoStore: Send + Sync {
    fn load_state(&self) -> Result<StoreState>;
    fn save_state(&self, state: &StoreState) -> Result<()>;
    fn update_state(&self, mutator: &mut dyn FnMut(&mut StoreState) -> bool) -> Result<StoreState> {
        let mut st = self.load_state()?;
        if mutator(&mut st) {
            self.save_state(&st)?;
        }
        Ok(st)
    }
    fn get_keys(&self, mailbox_code: &str) -> Result<Option<MailboxKeys>>;
    fn set_keys(&self, mailbox_code: &str, keys: &MailboxKeys) -> Result<String>;
    fn delete_keys(&self, mailbox_code: &str) -> Result<()>;
}

/// Cooperative cross-process `.lockdir` mutex compatible with `who-plugin`.
/// Fails closed with `WhoError("LOCK_TIMEOUT")` if the lock cannot be acquired.
fn with_file_lock<T>(path: &Path, timeout: Duration, f: impl FnOnce() -> Result<T>) -> Result<T> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| WhoError::new("IO_ERROR", e.to_string()))?;
    }
    let lock_dir = PathBuf::from(format!("{}.lockdir", path.display()));
    let effective_timeout = if timeout.is_zero() {
        Duration::from_millis(2500)
    } else {
        timeout
    };
    let deadline = Instant::now() + effective_timeout;
    let mut acquired = false;
    while Instant::now() < deadline {
        match fs::create_dir(&lock_dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o700));
                }
                acquired = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::symlink_metadata(&lock_dir) {
                    if let Ok(modified) = meta.modified() {
                        if SystemTime::now()
                            .duration_since(modified)
                            .unwrap_or_default()
                            > Duration::from_secs(15)
                        {
                            let _ = fs::remove_dir_all(&lock_dir);
                            continue;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(WhoError::new(
                    "IO_ERROR",
                    format!("failed to acquire Who file lock {}: {e}", lock_dir.display()),
                ));
            }
        }
    }
    if !acquired {
        return Err(WhoError::new(
            "LOCK_TIMEOUT",
            format!("timed out acquiring Who file lock: {}", lock_dir.display()),
        ));
    }
    let res = f();
    let _ = fs::remove_dir(&lock_dir);
    res
}

#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<StoreState>,
    keys: Mutex<BTreeMap<String, MailboxKeys>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WhoStore for MemoryStore {
    fn load_state(&self) -> Result<StoreState> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn save_state(&self, state: &StoreState) -> Result<()> {
        *self.state.lock().unwrap() = state.clone();
        Ok(())
    }

    fn update_state(&self, mutator: &mut dyn FnMut(&mut StoreState) -> bool) -> Result<StoreState> {
        let mut guard = self.state.lock().unwrap();
        let mut next = guard.clone();
        if mutator(&mut next) {
            *guard = next;
        }
        Ok(guard.clone())
    }

    fn get_keys(&self, mailbox_code: &str) -> Result<Option<MailboxKeys>> {
        Ok(self.keys.lock().unwrap().get(mailbox_code).cloned())
    }

    fn set_keys(&self, mailbox_code: &str, keys: &MailboxKeys) -> Result<String> {
        self.keys
            .lock()
            .unwrap()
            .insert(mailbox_code.to_string(), keys.clone());
        Ok("memory".to_string())
    }

    fn delete_keys(&self, mailbox_code: &str) -> Result<()> {
        self.keys.lock().unwrap().remove(mailbox_code);
        Ok(())
    }
}

/// Mode-0600 atomic JSON file store compatible with `who-plugin` directories.
pub struct FileStore {
    lock: Mutex<()>,
    pub data_dir: PathBuf,
    pub state_path: PathBuf,
    pub vault_path: PathBuf,
    pub lock_timeout: Duration,
}

impl FileStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| WhoError::new("IO_ERROR", e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            lock: Mutex::new(()),
            state_path: dir.join("mailboxes.json"),
            vault_path: dir.join("vault.json"),
            data_dir: dir,
            lock_timeout: Duration::from_millis(2500),
        })
    }

    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    fn atomic_write_json<T: serde::Serialize>(&self, path: &Path, val: &T) -> Result<()> {
        let content = serde_json::to_string_pretty(val)
            .map_err(|e| WhoError::new("SERIALIZE_ERROR", e.to_string()))?
            + "\n";
        let parent = path.parent().unwrap_or(&self.data_dir);
        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
            uuid::Uuid::new_v4()
        ));
        fs::write(&tmp, content).map_err(|e| WhoError::new("IO_ERROR", e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path).map_err(|e| WhoError::new("IO_ERROR", e.to_string()))?;
        Ok(())
    }

    fn read_vault(&self) -> BTreeMap<String, MailboxKeys> {
        fs::read_to_string(&self.vault_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }
    fn load_state_unlocked(&self) -> Result<StoreState> {
        match fs::read_to_string(&self.state_path) {
            Ok(raw) => Ok(serde_json::from_str(&raw).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoreState::default()),
            Err(e) => Err(WhoError::new("IO_ERROR", e.to_string())),
        }
    }
}

impl WhoStore for FileStore {
    fn load_state(&self) -> Result<StoreState> {
        let _g = self.lock.lock().unwrap();
        self.load_state_unlocked()
    }

    fn save_state(&self, state: &StoreState) -> Result<()> {
        let _g = self.lock.lock().unwrap();
        with_file_lock(&self.state_path, self.lock_timeout, || {
            self.atomic_write_json(&self.state_path, state)
        })
    }

    fn update_state(&self, mutator: &mut dyn FnMut(&mut StoreState) -> bool) -> Result<StoreState> {
        let _g = self.lock.lock().unwrap();
        with_file_lock(&self.state_path, self.lock_timeout, || {
            let mut st = self.load_state_unlocked()?;
            if mutator(&mut st) {
                self.atomic_write_json(&self.state_path, &st)?;
            }
            Ok(st)
        })
    }

    fn get_keys(&self, mailbox_code: &str) -> Result<Option<MailboxKeys>> {
        let _g = self.lock.lock().unwrap();
        let map = self.read_vault();
        Ok(map.get(&format!("mailbox_keys:{mailbox_code}")).cloned())
    }

    fn set_keys(&self, mailbox_code: &str, keys: &MailboxKeys) -> Result<String> {
        let _g = self.lock.lock().unwrap();
        with_file_lock(&self.vault_path, self.lock_timeout, || {
            let mut map = self.read_vault();
            map.insert(format!("mailbox_keys:{mailbox_code}"), keys.clone());
            self.atomic_write_json(&self.vault_path, &map)?;
            Ok("vault_file".to_string())
        })
    }

    fn delete_keys(&self, mailbox_code: &str) -> Result<()> {
        let _g = self.lock.lock().unwrap();
        with_file_lock(&self.vault_path, self.lock_timeout, || {
            let mut map = self.read_vault();
            if map.remove(&format!("mailbox_keys:{mailbox_code}")).is_some() {
                self.atomic_write_json(&self.vault_path, &map)?;
            }
            Ok(())
        })
    }
}
