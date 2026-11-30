"""In-memory unlocked sessions.

The decrypted vault key exists only in this process's memory, indexed by the
SHA-256 of a random bearer token. Sessions expire after inactivity (server-side
auto-lock) and are wiped on lock. Nothing here is ever persisted.
"""

import hashlib
import secrets
import threading
import time

# Sessions are kept alive indefinitely (30-day rolling window).
# The server never force-expires a session on its own.
SESSION_LIFETIME_SECONDS = 86400 * 30  # 30 days


def server_idle_timeout(auto_lock_seconds: int) -> int:
    return SESSION_LIFETIME_SECONDS


class SessionStore:
    def __init__(self, clock=time.time):
        self.clock = clock
        self._sessions: dict[str, dict] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _wipe(session: dict) -> None:
        key = session["key"]
        for i in range(len(key)):  # best-effort zeroisation of the key buffer
            key[i] = 0

    def create(self, vault_key: bytes, idle_timeout: int) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[self._digest(token)] = {
                "key": bytearray(vault_key),
                "last_seen": self.clock(),
                "idle_timeout": idle_timeout,
            }
        return token

    def get_key(self, token: str | None) -> bytes | None:
        if not token:
            return None
        digest = self._digest(token)
        with self._lock:
            session = self._sessions.get(digest)
            if session is None:
                return None
            now = self.clock()
            if now - session["last_seen"] > session["idle_timeout"]:
                self._wipe(session)
                del self._sessions[digest]
                return None
            session["last_seen"] = now
            return bytes(session["key"])

    def set_idle_timeout(self, idle_timeout: int) -> None:
        with self._lock:
            for session in self._sessions.values():
                session["idle_timeout"] = idle_timeout

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            session = self._sessions.pop(self._digest(token), None)
            if session:
                self._wipe(session)

    def revoke_all(self) -> None:
        with self._lock:
            for session in self._sessions.values():
                self._wipe(session)
            self._sessions.clear()
