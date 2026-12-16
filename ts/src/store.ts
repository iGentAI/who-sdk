import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { WhoError, type MailboxKeys, type StoreState, type WhoStore } from "./types.js";

const KEYCHAIN_SERVICE = "ai.igent.who";
const SAFE_KEYCHAIN_NAME_RE = /^[a-zA-Z0-9._:@/-]{1,128}$/;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  try {
    Atomics.wait(SLEEP_BUF, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // fallback busy wait
    }
  }
}

/**
 * Cooperative cross-process mutex coordinated with `who-plugin` using an
 * atomic sibling `.lockdir` directory (with 15s stale-lock recovery).
 * Fails closed with `WhoError("LOCK_TIMEOUT")` if the lock cannot be acquired.
 */
function withFileLock<T>(filePath: string, fn: () => T, timeoutMs = 2500): T {
  const lockDir = `${filePath}.lockdir`;
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const deadline = Date.now() + Math.max(10, Number(timeoutMs) || 2500);
  let acquired = false;
  while (Date.now() < deadline) {
    try {
      fs.mkdirSync(lockDir, { mode: 0o700 });
      acquired = true;
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") {
        throw new WhoError(`Failed to acquire Who file lock '${lockDir}': ${(err as Error)?.message || String(err)}`, "IO_ERROR");
      }
      try {
        const st = fs.lstatSync(lockDir);
        if (Date.now() - st.mtimeMs > 15_000) {
          fs.rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue;
      }
      sleepSyncMs(10);
    }
  }
  if (!acquired) {
    throw new WhoError(`Timed out acquiring Who file lock '${lockDir}'.`, "LOCK_TIMEOUT");
  }
  try {
    return fn();
  } finally {
    try {
      fs.rmdirSync(lockDir);
    } catch {
      // ignore
    }
  }
}

function emptyState(): StoreState {
  return { defaultCode: null, mailboxes: {}, peerPins: {} };
}

function cloneState(s: StoreState): StoreState {
  return JSON.parse(JSON.stringify(s)) as StoreState;
}

export class MemoryStore implements WhoStore {
  private state: StoreState = emptyState();
  private keys = new Map<string, MailboxKeys>();

  loadState(): StoreState {
    return cloneState(this.state);
  }

  saveState(state: StoreState): void {
    this.state = cloneState(state);
  }

  updateState(mutator: (state: StoreState) => boolean | void): StoreState {
    const next = cloneState(this.state);
    if (mutator(next) !== false) {
      this.state = cloneState(next);
    }
    return cloneState(this.state);
  }

  getKeys(mailboxCode: string): MailboxKeys | null {
    const k = this.keys.get(mailboxCode);
    return k ? ({ ...k } as MailboxKeys) : null;
  }

  setKeys(mailboxCode: string, keys: MailboxKeys): string {
    this.keys.set(mailboxCode, { ...keys });
    return "memory";
  }

  deleteKeys(mailboxCode: string): void {
    this.keys.delete(mailboxCode);
  }
}

function atomicWriteJson(filePath: string, value: unknown, mode = 0o600): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", { mode, flag: "wx" });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  fs.renameSync(tmp, filePath);
}

function macKeychainGet(account: string): string | null {
  if (process.platform !== "darwin") return null;
  if (!SAFE_KEYCHAIN_NAME_RE.test(account)) return null;
  try {
    const out = execFileSync("/usr/bin/security", ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
    });
    const trimmed = out.replace(/\r?\n$/, "");
    if (!trimmed) return null;
    if (!trimmed.startsWith("{") && /^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
      const decoded = Buffer.from(trimmed, "hex").toString("utf8");
      if (decoded.startsWith("{")) return decoded;
    }
    return trimmed;
  } catch {
    return null;
  }
}

function macKeychainSet(account: string, secret: string): boolean {
  if (process.platform !== "darwin") return false;
  if (!SAFE_KEYCHAIN_NAME_RE.test(account)) return false;
  try {
    const hexSecret = Buffer.from(secret, "utf8").toString("hex");
    const cmdLine = `add-generic-password -U -s "${KEYCHAIN_SERVICE}" -a "${account}" -X "${hexSecret}"\n`;
    execFileSync("/usr/bin/security", ["-i"], {
      input: cmdLine,
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 3000,
    });
    return macKeychainGet(account) === secret;
  } catch {
    return false;
  }
}

function macKeychainDelete(account: string): void {
  if (process.platform !== "darwin") return;
  if (!SAFE_KEYCHAIN_NAME_RE.test(account)) return;
  try {
    execFileSync("/usr/bin/security", ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account], {
      stdio: ["ignore", "ignore", "ignore"],
      timeout: 3000,
    });
  } catch {
    // ignore missing entry
  }
}

export interface FileStoreOptions {
  useKeychain?: boolean;
  lockTimeoutMs?: number;
}

/**
 * Mode-0600 atomic JSON file store compatible with `who-plugin` data directories
 * (`mailboxes.json` + `vault.json`, with optional macOS Keychain secret storage).
 */
export class FileStore implements WhoStore {
  readonly dataDir: string;
  readonly statePath: string;
  readonly vaultPath: string;
  readonly lockTimeoutMs: number;
  private readonly dirScope: string;
  private readonly useKeychain: boolean;

  constructor(dataDir?: string, options: FileStoreOptions = {}) {
    this.dataDir = path.resolve(dataDir || process.env.WHO_DATA_DIR || path.join(os.homedir(), ".config", "who", "sdk"));
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.dataDir, 0o700);
    } catch {
      // ignore
    }
    this.statePath = path.join(this.dataDir, "mailboxes.json");
    this.vaultPath = path.join(this.dataDir, "vault.json");
    this.lockTimeoutMs = options.lockTimeoutMs ?? 2500;
    this.dirScope = crypto.createHash("sha256").update(this.dataDir).digest("hex").slice(0, 10);
    const envDisabled =
      process.env.WHO_DISABLE_KEYCHAIN === "1" ||
      String(process.env.WHO_DISABLE_KEYCHAIN || "").toLowerCase() === "true";
    this.useKeychain = options.useKeychain !== undefined ? options.useKeychain : process.platform === "darwin" && !envDisabled;
  }

  loadState(): StoreState {
    try {
      if (!fs.existsSync(this.statePath)) return emptyState();
      const parsed = JSON.parse(fs.readFileSync(this.statePath, "utf8")) as Partial<StoreState>;
      return {
        defaultCode: parsed.defaultCode ?? null,
        mailboxes: parsed.mailboxes && typeof parsed.mailboxes === "object" ? parsed.mailboxes : {},
        peerPins: parsed.peerPins && typeof parsed.peerPins === "object" ? parsed.peerPins : {},
      };
    } catch {
      return emptyState();
    }
  }

  saveState(state: StoreState): void {
    withFileLock(
      this.statePath,
      () => {
        atomicWriteJson(this.statePath, state, 0o600);
      },
      this.lockTimeoutMs,
    );
  }

  updateState(mutator: (state: StoreState) => boolean | void): StoreState {
    return withFileLock(
      this.statePath,
      () => {
        const st = this.loadState();
        if (mutator(st) !== false) {
          atomicWriteJson(this.statePath, st, 0o600);
        }
        return st;
      },
      this.lockTimeoutMs,
    );
  }

  private readVault(): Record<string, MailboxKeys> {
    try {
      if (!fs.existsSync(this.vaultPath)) return {};
      const parsed = JSON.parse(fs.readFileSync(this.vaultPath, "utf8"));
      return parsed && typeof parsed === "object" ? (parsed as Record<string, MailboxKeys>) : {};
    } catch {
      return {};
    }
  }

  getKeys(mailboxCode: string): MailboxKeys | null {
    const account = `mailbox_keys:${mailboxCode}`;
    if (this.useKeychain) {
      const kc = macKeychainGet(`${this.dirScope}:${account}`);
      if (kc) {
        try {
          return JSON.parse(kc) as MailboxKeys;
        } catch {
          return null;
        }
      }
    }
    const map = this.readVault();
    return Object.prototype.hasOwnProperty.call(map, account) ? map[account] : null;
  }

  setKeys(mailboxCode: string, keys: MailboxKeys): string {
    const account = `mailbox_keys:${mailboxCode}`;
    const raw = JSON.stringify(keys);
    if (this.useKeychain && macKeychainSet(`${this.dirScope}:${account}`, raw)) {
      withFileLock(
        this.vaultPath,
        () => {
          const map = this.readVault();
          if (Object.prototype.hasOwnProperty.call(map, account)) {
            delete map[account];
            atomicWriteJson(this.vaultPath, map, 0o600);
          }
        },
        this.lockTimeoutMs,
      );
      return "keychain";
    }
    withFileLock(
      this.vaultPath,
      () => {
        const map = this.readVault();
        map[account] = keys;
        atomicWriteJson(this.vaultPath, map, 0o600);
      },
      this.lockTimeoutMs,
    );
    return "vault_file";
  }

  deleteKeys(mailboxCode: string): void {
    const account = `mailbox_keys:${mailboxCode}`;
    if (this.useKeychain) {
      macKeychainDelete(`${this.dirScope}:${account}`);
    }
    withFileLock(
      this.vaultPath,
      () => {
        const map = this.readVault();
        if (Object.prototype.hasOwnProperty.call(map, account)) {
          delete map[account];
          atomicWriteJson(this.vaultPath, map, 0o600);
        }
      },
      this.lockTimeoutMs,
    );
  }
}
