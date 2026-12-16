from __future__ import annotations

import contextlib
import copy
import json
import os
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Protocol

from .errors import WhoError


def _empty_state() -> dict[str, Any]:
    return {"defaultCode": None, "mailboxes": {}, "peerPins": {}}


class WhoStore(Protocol):
    def load_state(self) -> dict[str, Any]: ...
    def save_state(self, state: dict[str, Any]) -> None: ...
    def get_keys(self, mailbox_code: str) -> dict[str, Any] | None: ...
    def set_keys(self, mailbox_code: str, keys: dict[str, Any]) -> str: ...
    def delete_keys(self, mailbox_code: str) -> None: ...


@contextlib.contextmanager
def _file_lock(path: Path, timeout_s: float = 2.5) -> Iterator[None]:
    """Cooperative cross-process `.lockdir` mutex compatible with who-plugin.

    Fails closed with `WhoError(..., "LOCK_TIMEOUT")` if the lock cannot be acquired.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_dir = Path(f"{path}.lockdir")
    deadline = time.monotonic() + max(0.01, float(timeout_s))
    acquired = False
    while time.monotonic() < deadline:
        try:
            os.mkdir(str(lock_dir), 0o700)
            acquired = True
            break
        except FileExistsError:
            try:
                st = os.lstat(str(lock_dir))
                if time.time() - st.st_mtime > 15.0:
                    shutil.rmtree(str(lock_dir), ignore_errors=True)
                    continue
            except OSError:
                continue
            time.sleep(0.01)
        except OSError as exc:
            raise WhoError(f"Failed to acquire Who file lock '{lock_dir}': {exc}", "IO_ERROR") from exc
    if not acquired:
        raise WhoError(f"Timed out acquiring Who file lock '{lock_dir}'.", "LOCK_TIMEOUT")
    try:
        yield
    finally:
        try:
            os.rmdir(str(lock_dir))
        except OSError:
            pass


class MemoryStore:
    """In-memory store ideal for tests, ephemeral agents, and serverless workers."""

    def __init__(self) -> None:
        self._state: dict[str, Any] = _empty_state()
        self._keys: dict[str, dict[str, Any]] = {}

    def load_state(self) -> dict[str, Any]:
        return copy.deepcopy(self._state)

    def save_state(self, state: dict[str, Any]) -> None:
        self._state = copy.deepcopy(state)

    def update_state(self, mutator: Callable[[dict[str, Any]], bool | None]) -> dict[str, Any]:
        st = self.load_state()
        if mutator(st) is not False:
            self.save_state(st)
        return self.load_state()

    def get_keys(self, mailbox_code: str) -> dict[str, Any] | None:
        k = self._keys.get(mailbox_code)
        return copy.deepcopy(k) if k is not None else None

    def set_keys(self, mailbox_code: str, keys: dict[str, Any]) -> str:
        self._keys[mailbox_code] = copy.deepcopy(keys)
        return "memory"

    def delete_keys(self, mailbox_code: str) -> None:
        self._keys.pop(mailbox_code, None)


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2) + "\n")
    except Exception:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    try:
        os.chmod(str(tmp), 0o600)
    except OSError:
        pass
    os.replace(str(tmp), str(path))


class FileStore:
    """Mode-0600 atomic JSON file store compatible with who-plugin directories."""

    def __init__(self, data_dir: str | Path | None = None, *, lock_timeout: float = 2.5) -> None:
        base = data_dir or os.environ.get("WHO_DATA_DIR") or (Path.home() / ".config" / "who" / "sdk")
        self.data_dir = Path(base).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(str(self.data_dir), 0o700)
        except OSError:
            pass
        self.state_path = self.data_dir / "mailboxes.json"
        self.vault_path = self.data_dir / "vault.json"
        self.lock_timeout = float(lock_timeout)

    def load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return _empty_state()
        try:
            parsed = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                return _empty_state()
            return {
                "defaultCode": parsed.get("defaultCode"),
                "mailboxes": parsed.get("mailboxes") if isinstance(parsed.get("mailboxes"), dict) else {},
                "peerPins": parsed.get("peerPins") if isinstance(parsed.get("peerPins"), dict) else {},
            }
        except Exception:
            return _empty_state()

    def save_state(self, state: dict[str, Any]) -> None:
        with _file_lock(self.state_path, self.lock_timeout):
            _atomic_write_json(self.state_path, state)

    def update_state(self, mutator: Callable[[dict[str, Any]], bool | None]) -> dict[str, Any]:
        with _file_lock(self.state_path, self.lock_timeout):
            st = self.load_state()
            if mutator(st) is not False:
                _atomic_write_json(self.state_path, st)
            return st

    def _read_vault(self) -> dict[str, Any]:
        if not self.vault_path.exists():
            return {}
        try:
            parsed = json.loads(self.vault_path.read_text(encoding="utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def get_keys(self, mailbox_code: str) -> dict[str, Any] | None:
        account = f"mailbox_keys:{mailbox_code}"
        vault = self._read_vault()
        val = vault.get(account)
        return copy.deepcopy(val) if isinstance(val, dict) else None

    def set_keys(self, mailbox_code: str, keys: dict[str, Any]) -> str:
        account = f"mailbox_keys:{mailbox_code}"
        with _file_lock(self.vault_path, self.lock_timeout):
            vault = self._read_vault()
            vault[account] = copy.deepcopy(keys)
            _atomic_write_json(self.vault_path, vault)
        return "vault_file"

    def delete_keys(self, mailbox_code: str) -> None:
        account = f"mailbox_keys:{mailbox_code}"
        with _file_lock(self.vault_path, self.lock_timeout):
            vault = self._read_vault()
            if account in vault:
                del vault[account]
                _atomic_write_json(self.vault_path, vault)
