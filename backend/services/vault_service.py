"""The encrypted vault.

Key hierarchy
-------------
    PIN --PBKDF2-HMAC-SHA256(salt, iterations)--> KEK (256-bit, never stored)
    KEK --AES-256-GCM--> wraps a random 256-bit vault key (stored wrapped)
    vault key --AES-256-GCM(nonce, AAD=row id)--> each credential payload

A correct PIN is proven by successfully unwrapping the vault key (the GCM tag
fails for any other KEK), so no PIN hash or verifier is stored. Changing the
PIN re-wraps the vault key without re-encrypting every credential.

Brute-force resistance
----------------------
A PIN has a small keyspace (a 6-digit PIN has 10^6 values), so security
relies on (1) the KDF work factor making every guess expensive and (2) the
server-side attempt limit with progressive lockout implemented below.
"""

import base64
import threading
import time
import uuid
from datetime import datetime, timezone

from models.credential import ValidationError, validate_payload
from services import encryption, kdf
from services.database import Database

VAULT_KEY_AAD = b"secure-password-vault:vault-key:v1"
EXPORT_FORMAT = "secure-password-vault-export"
EXPORT_VERSION = 1

PIN_MIN_LENGTH = 4
PIN_MAX_LENGTH = 12
BASE_LOCKOUT_SECONDS = 30
MAX_LOCKOUT_SECONDS = 3600


class VaultError(Exception):
    """Base class for vault errors that are safe to show to the user."""


class VaultNotInitialized(VaultError):
    pass


class VaultAlreadyInitialized(VaultError):
    pass


class InvalidPin(VaultError):
    def __init__(self, remaining_attempts: int, lockout_seconds: float):
        super().__init__("incorrect PIN")
        self.remaining_attempts = remaining_attempts
        self.lockout_seconds = lockout_seconds


class LockedOut(VaultError):
    def __init__(self, retry_after: float):
        super().__init__("too many incorrect attempts")
        self.retry_after = retry_after


class CredentialNotFound(VaultError):
    pass


class CorruptVault(VaultError):
    pass


class InvalidExport(VaultError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _credential_aad(credential_id: str) -> bytes:
    return f"secure-password-vault:credential:{credential_id}".encode("utf-8")


def validate_pin(pin) -> str:
    if not isinstance(pin, str) or not pin.isascii() or not pin.isdigit():
        raise ValidationError("PIN must contain digits only")
    if not PIN_MIN_LENGTH <= len(pin) <= PIN_MAX_LENGTH:
        raise ValidationError(f"PIN must be {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} digits")
    return pin


def lockout_duration(failed_attempts: int, max_attempts: int) -> float:
    """Progressive lockout: none until `max_attempts` consecutive failures,
    then 30 s, doubling with every further failure, capped at one hour."""
    if failed_attempts < max_attempts:
        return 0
    return min(BASE_LOCKOUT_SECONDS * 2 ** (failed_attempts - max_attempts), MAX_LOCKOUT_SECONDS)


class VaultService:
    def __init__(self, db: Database, iterations: int, clock=time.time):
        self.db = db
        self.iterations = iterations
        self.clock = clock
        # Serialises PIN checks so parallel requests cannot race the attempt counter.
        self._auth_lock = threading.Lock()

    # ----------------------------------------------------------------- state
    def _vault_row(self):
        with self.db.connect() as conn:
            return conn.execute("SELECT * FROM vault WHERE id = 1").fetchone()

    def is_initialized(self) -> bool:
        return self._vault_row() is not None

    def status(self, max_attempts: int) -> dict:
        row = self._vault_row()
        if row is None:
            return {"initialized": False}
        failed = row["failed_attempts"]
        return {
            "initialized": True,
            "failed_attempts": failed,
            "max_attempts": max_attempts,
            "remaining_attempts": max(0, max_attempts - failed),
            "lockout_seconds": max(0.0, row["lockout_until"] - self.clock()),
        }

    # ------------------------------------------------------- setup / unlock
    def _wrap(self, pin: str, vault_key: bytes) -> dict:
        salt = kdf.generate_salt()
        kek = kdf.derive_key(pin, salt, self.iterations)
        nonce, wrapped = encryption.encrypt(kek, vault_key, VAULT_KEY_AAD)
        return {
            "kdf_algorithm": kdf.KDF_ALGORITHM,
            "kdf_iterations": self.iterations,
            "salt": salt,
            "wrapped_key_nonce": nonce,
            "wrapped_key": wrapped,
        }

    def setup(self, pin: str) -> bytes:
        validate_pin(pin)
        with self._auth_lock:
            if self.is_initialized():
                raise VaultAlreadyInitialized("vault already exists")
            vault_key = encryption.generate_key()
            wrapped = self._wrap(pin, vault_key)
            now = _now_iso()
            with self.db.connect() as conn:
                conn.execute(
                    """INSERT INTO vault (id, kdf_algorithm, kdf_iterations, salt, wrapped_key_nonce,
                       wrapped_key, failed_attempts, lockout_until, created_at, updated_at)
                       VALUES (1, :kdf_algorithm, :kdf_iterations, :salt, :wrapped_key_nonce,
                       :wrapped_key, 0, 0, :now, :now)""",
                    {**wrapped, "now": now},
                )
            return vault_key

    def unlock(self, pin, max_attempts: int) -> bytes:
        """Verify the PIN and return the vault key, enforcing the attempt limit."""
        with self._auth_lock:
            row = self._vault_row()
            if row is None:
                raise VaultNotInitialized("vault has not been set up")
            now = self.clock()
            if row["lockout_until"] > now:
                raise LockedOut(row["lockout_until"] - now)

            vault_key = None
            if isinstance(pin, str) and pin.isascii() and pin.isdigit() and len(pin) <= PIN_MAX_LENGTH:
                kek = kdf.derive_key(pin, row["salt"], row["kdf_iterations"])
                try:
                    vault_key = encryption.decrypt(kek, row["wrapped_key_nonce"], row["wrapped_key"], VAULT_KEY_AAD)
                except encryption.DecryptionError:
                    vault_key = None

            with self.db.connect() as conn:
                if vault_key is not None:
                    conn.execute("UPDATE vault SET failed_attempts = 0, lockout_until = 0 WHERE id = 1")
                    return vault_key
                failed = row["failed_attempts"] + 1
                lockout = lockout_duration(failed, max_attempts)
                conn.execute(
                    "UPDATE vault SET failed_attempts = ?, lockout_until = ? WHERE id = 1",
                    (failed, now + lockout if lockout else 0),
                )
            raise InvalidPin(max(0, max_attempts - failed), lockout)

    def change_pin(self, current_pin, new_pin, max_attempts: int) -> None:
        validate_pin(new_pin)
        vault_key = self.unlock(current_pin, max_attempts)
        wrapped = self._wrap(new_pin, vault_key)
        with self.db.connect() as conn:
            conn.execute(
                """UPDATE vault SET kdf_algorithm = :kdf_algorithm, kdf_iterations = :kdf_iterations,
                   salt = :salt, wrapped_key_nonce = :wrapped_key_nonce, wrapped_key = :wrapped_key,
                   updated_at = :now WHERE id = 1""",
                {**wrapped, "now": _now_iso()},
            )

    def clear(self) -> None:
        """Permanently delete the vault and every credential."""
        with self._auth_lock, self.db.connect() as conn:
            conn.execute("DELETE FROM credentials")
            conn.execute("DELETE FROM vault")

    # ------------------------------------------------------------ credentials
    @staticmethod
    def _row_to_credential(key: bytes, row) -> dict:
        try:
            payload = encryption.decrypt_json(key, row["nonce"], row["ciphertext"], _credential_aad(row["id"]))
        except encryption.DecryptionError:
            # Surface the damaged row instead of failing the whole vault.
            return {"id": row["id"], "corrupt": True, "created_at": row["created_at"], "updated_at": row["updated_at"]}
        return {"id": row["id"], "created_at": row["created_at"], "updated_at": row["updated_at"], **payload}

    def list_credentials(self, key: bytes) -> list[dict]:
        with self.db.connect() as conn:
            rows = conn.execute("SELECT * FROM credentials ORDER BY created_at, id").fetchall()
        return [self._row_to_credential(key, row) for row in rows]

    def _get_row(self, credential_id: str):
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM credentials WHERE id = ?", (credential_id,)).fetchone()
        if row is None:
            raise CredentialNotFound("credential not found")
        return row

    def get_credential(self, key: bytes, credential_id: str) -> dict:
        return self._row_to_credential(key, self._get_row(credential_id))

    def _write(self, key: bytes, credential_id: str, payload: dict, created_at: str, insert: bool) -> dict:
        nonce, ciphertext = encryption.encrypt_json(key, payload, _credential_aad(credential_id))
        now = _now_iso()
        with self.db.connect() as conn:
            if insert:
                conn.execute(
                    "INSERT INTO credentials (id, nonce, ciphertext, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (credential_id, nonce, ciphertext, created_at, now),
                )
            else:
                conn.execute(
                    "UPDATE credentials SET nonce = ?, ciphertext = ?, updated_at = ? WHERE id = ?",
                    (nonce, ciphertext, now, credential_id),
                )
        return {"id": credential_id, "created_at": created_at, "updated_at": now, **payload}

    def create_credential(self, key: bytes, data) -> dict:
        payload = validate_payload(data, partial=False)
        payload["password_updated_at"] = _now_iso()
        return self._write(key, str(uuid.uuid4()), payload, _now_iso(), insert=True)

    def update_credential(self, key: bytes, credential_id: str, changes) -> dict:
        cleaned = validate_payload(changes, partial=True)
        row = self._get_row(credential_id)
        current = self._row_to_credential(key, row)
        if current.get("corrupt"):
            raise CorruptVault("this credential could not be decrypted")
        payload = {k: v for k, v in current.items() if k not in ("id", "created_at", "updated_at")}
        if "password" in cleaned and cleaned["password"] != payload.get("password"):
            payload["password_updated_at"] = _now_iso()
            # A breach result belongs to one specific password; never carry it over.
            if "hibp" not in cleaned:
                cleaned["hibp"] = {"status": "unchecked", "count": 0, "checked_at": None}
        payload.update(cleaned)
        return self._write(key, credential_id, payload, row["created_at"], insert=False)

    def delete_credential(self, credential_id: str) -> None:
        with self.db.connect() as conn:
            cursor = conn.execute("DELETE FROM credentials WHERE id = ?", (credential_id,))
        if cursor.rowcount == 0:
            raise CredentialNotFound("credential not found")

    # --------------------------------------------------------- export/import
    def export_vault(self) -> dict:
        """Encrypted export: the wrapped vault key plus every ciphertext.
        Opening it requires the PIN that was active at export time."""
        row = self._vault_row()
        if row is None:
            raise VaultNotInitialized("vault has not been set up")
        b64 = lambda b: base64.b64encode(b).decode("ascii")
        with self.db.connect() as conn:
            creds = conn.execute("SELECT * FROM credentials ORDER BY created_at, id").fetchall()
        return {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "exported_at": _now_iso(),
            "kdf": {"algorithm": row["kdf_algorithm"], "iterations": row["kdf_iterations"], "salt": b64(row["salt"])},
            "vault_key": {"nonce": b64(row["wrapped_key_nonce"]), "ciphertext": b64(row["wrapped_key"])},
            "credentials": [
                {
                    "id": c["id"],
                    "nonce": b64(c["nonce"]),
                    "ciphertext": b64(c["ciphertext"]),
                    "created_at": c["created_at"],
                    "updated_at": c["updated_at"],
                }
                for c in creds
            ],
        }

    def import_vault(self, key: bytes, export, export_pin) -> int:
        """Decrypt an export file with its PIN and merge its credentials into
        this vault, re-encrypting each one under the current vault key."""
        try:
            if export.get("format") != EXPORT_FORMAT or export.get("version") != EXPORT_VERSION:
                raise InvalidExport("this is not a Secure Password Vault export file")
            if export["kdf"]["algorithm"] != kdf.KDF_ALGORITHM:
                raise InvalidExport("unsupported key-derivation algorithm")
            salt = base64.b64decode(export["kdf"]["salt"], validate=True)
            iterations = int(export["kdf"]["iterations"])
            wrapped_nonce = base64.b64decode(export["vault_key"]["nonce"], validate=True)
            wrapped = base64.b64decode(export["vault_key"]["ciphertext"], validate=True)
            items = export["credentials"]
            if not isinstance(items, list):
                raise InvalidExport("export file is malformed")
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, InvalidExport):
                raise
            raise InvalidExport("export file is malformed") from exc
        if not isinstance(export_pin, str) or not export_pin.isdigit():
            raise InvalidExport("enter the PIN that was used when this file was exported")
        try:
            export_kek = kdf.derive_key(export_pin, salt, iterations)
            export_key = encryption.decrypt(export_kek, wrapped_nonce, wrapped, VAULT_KEY_AAD)
        except (ValueError, encryption.DecryptionError) as exc:
            raise InvalidExport("incorrect PIN for this export file") from exc

        payloads = []
        for item in items:
            try:
                payload = encryption.decrypt_json(
                    export_key,
                    base64.b64decode(item["nonce"], validate=True),
                    base64.b64decode(item["ciphertext"], validate=True),
                    _credential_aad(item["id"]),
                )
                password_updated_at = payload.pop("password_updated_at", None)
                cleaned = validate_payload(payload, partial=False)
            except (KeyError, TypeError, ValueError, encryption.DecryptionError) as exc:
                raise InvalidExport("export file contains a damaged credential") from exc
            cleaned["password_updated_at"] = password_updated_at or _now_iso()
            payloads.append((cleaned, item.get("created_at") or _now_iso()))
        for payload, created_at in payloads:
            self._write(key, str(uuid.uuid4()), payload, created_at, insert=True)
        return len(payloads)
