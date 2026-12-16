package whosdk

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Store abstracts mailbox metadata, TOFU peer pins, and local cryptographic key storage.
type Store interface {
	LoadState() (StoreState, error)
	SaveState(state StoreState) error
	GetKeys(mailboxCode string) (*MailboxKeys, error)
	SetKeys(mailboxCode string, keys MailboxKeys) (string, error)
	DeleteKeys(mailboxCode string) error
}

// StateUpdater is optionally implemented by stores supporting atomic locked read-modify-write.
type StateUpdater interface {
	UpdateState(mutator func(*StoreState) bool) (StoreState, error)
}

func withFileLock(path string, timeout time.Duration, fn func() error) error {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	lockDir := path + ".lockdir"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return &Error{Code: "IO_ERROR", Message: fmt.Sprintf("failed to prepare lock dir for %s: %v", path, err)}
	}
	deadline := time.Now().Add(timeout)
	acquired := false
	for time.Now().Before(deadline) {
		err := os.Mkdir(lockDir, 0o700)
		if err == nil {
			acquired = true
			break
		}
		if !os.IsExist(err) {
			return &Error{Code: "IO_ERROR", Message: fmt.Sprintf("failed to acquire Who file lock %s: %v", lockDir, err)}
		}
		if info, statErr := os.Lstat(lockDir); statErr == nil && time.Since(info.ModTime()) > 15*time.Second {
			_ = os.RemoveAll(lockDir)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !acquired {
		return &Error{Code: "LOCK_TIMEOUT", Message: fmt.Sprintf("timed out acquiring Who file lock: %s", lockDir)}
	}
	defer func() {
		_ = os.Remove(lockDir)
	}()
	return fn()
}

func emptyState() StoreState {
	return StoreState{
		Mailboxes: map[string]LocalMailbox{},
		PeerPins:  map[string]PeerPin{},
	}
}

func cloneState(s StoreState) StoreState {
	b, err := json.Marshal(s)
	if err != nil {
		return emptyState()
	}
	var out StoreState
	if err := json.Unmarshal(b, &out); err != nil {
		return emptyState()
	}
	if out.Mailboxes == nil {
		out.Mailboxes = map[string]LocalMailbox{}
	}
	if out.PeerPins == nil {
		out.PeerPins = map[string]PeerPin{}
	}
	return out
}

// MemoryStore is a goroutine-safe in-memory Store.
type MemoryStore struct {
	mu    sync.RWMutex
	state StoreState
	keys  map[string]MailboxKeys
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		state: emptyState(),
		keys:  map[string]MailboxKeys{},
	}
}

func (m *MemoryStore) LoadState() (StoreState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneState(m.state), nil
}

func (m *MemoryStore) SaveState(state StoreState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = cloneState(state)
	return nil
}

func (m *MemoryStore) UpdateState(mutator func(*StoreState) bool) (StoreState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := cloneState(m.state)
	if mutator(&next) {
		m.state = cloneState(next)
	}
	return cloneState(m.state), nil
}

func (m *MemoryStore) GetKeys(mailboxCode string) (*MailboxKeys, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.keys[mailboxCode]
	if !ok {
		return nil, nil
	}
	cp := k
	return &cp, nil
}

func (m *MemoryStore) SetKeys(mailboxCode string, keys MailboxKeys) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[mailboxCode] = keys
	return "memory", nil
}

func (m *MemoryStore) DeleteKeys(mailboxCode string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, mailboxCode)
	return nil
}

// FileStore stores mailboxes.json and vault.json atomically with mode 0600,
// compatible with who-plugin directories.
type FileStore struct {
	mu          sync.Mutex
	DataDir     string
	StatePath   string
	VaultPath   string
	LockTimeout time.Duration
}

func NewFileStore(dataDir string) (*FileStore, error) {
	dir := dataDir
	if dir == "" {
		dir = os.Getenv("WHO_DATA_DIR")
	}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".config", "who", "sdk")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(abs, 0o700)
	return &FileStore{
		DataDir:     abs,
		StatePath:   filepath.Join(abs, "mailboxes.json"),
		VaultPath:   filepath.Join(abs, "vault.json"),
		LockTimeout: 2500 * time.Millisecond,
	}, nil
}

func atomicWriteJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp."+hex.EncodeToString(rnd[:]))
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, path)
}

func (f *FileStore) loadStateUnlocked() (StoreState, error) {
	b, err := os.ReadFile(f.StatePath)
	if err != nil {
		if os.IsNotExist(err) {
			return emptyState(), nil
		}
		return emptyState(), err
	}
	var st StoreState
	if err := json.Unmarshal(b, &st); err != nil {
		return emptyState(), nil
	}
	if st.Mailboxes == nil {
		st.Mailboxes = map[string]LocalMailbox{}
	}
	if st.PeerPins == nil {
		st.PeerPins = map[string]PeerPin{}
	}
	return st, nil
}

func (f *FileStore) LoadState() (StoreState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loadStateUnlocked()
}

func (f *FileStore) SaveState(state StoreState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return withFileLock(f.StatePath, f.LockTimeout, func() error {
		return atomicWriteJSON(f.StatePath, state)
	})
}

func (f *FileStore) UpdateState(mutator func(*StoreState) bool) (StoreState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out StoreState
	err := withFileLock(f.StatePath, f.LockTimeout, func() error {
		st, err := f.loadStateUnlocked()
		if err != nil {
			return err
		}
		if mutator(&st) {
			if err := atomicWriteJSON(f.StatePath, st); err != nil {
				return err
			}
		}
		out = st
		return nil
	})
	return out, err
}

func (f *FileStore) readVaultLocked() map[string]MailboxKeys {
	b, err := os.ReadFile(f.VaultPath)
	if err != nil {
		return map[string]MailboxKeys{}
	}
	var m map[string]MailboxKeys
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return map[string]MailboxKeys{}
	}
	return m
}

func (f *FileStore) GetKeys(mailboxCode string) (*MailboxKeys, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.readVaultLocked()
	k, ok := m["mailbox_keys:"+mailboxCode]
	if !ok {
		return nil, nil
	}
	cp := k
	return &cp, nil
}

func (f *FileStore) SetKeys(mailboxCode string, keys MailboxKeys) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := withFileLock(f.VaultPath, f.LockTimeout, func() error {
		m := f.readVaultLocked()
		m["mailbox_keys:"+mailboxCode] = keys
		return atomicWriteJSON(f.VaultPath, m)
	})
	if err != nil {
		return "", err
	}
	return "vault_file", nil
}

func (f *FileStore) DeleteKeys(mailboxCode string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return withFileLock(f.VaultPath, f.LockTimeout, func() error {
		m := f.readVaultLocked()
		k := "mailbox_keys:" + mailboxCode
		if _, ok := m[k]; !ok {
			return nil
		}
		delete(m, k)
		return atomicWriteJSON(f.VaultPath, m)
	})
}
