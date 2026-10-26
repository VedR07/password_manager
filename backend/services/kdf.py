"""Key derivation: PIN -> 256-bit key-encryption key (KEK).

PBKDF2-HMAC-SHA256 with a per-vault random 128-bit salt. The iteration count
is stored alongside the salt so it can be raised later without breaking old
vaults or exports.
"""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KDF_ALGORITHM = "pbkdf2-hmac-sha256"
SALT_BYTES = 16
KEY_BYTES = 32  # 256-bit key for AES-256-GCM

MIN_ITERATIONS = 1_000  # floor only so tests can run fast; production uses Config.KDF_ITERATIONS
MAX_ITERATIONS = 10_000_000  # bounds work an imported file can demand


def generate_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def derive_key(secret: str, salt: bytes, iterations: int) -> bytes:
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("KDF iteration count out of range")
    if len(salt) < SALT_BYTES:
        raise ValueError("KDF salt too short")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt, iterations=iterations)
    return kdf.derive(secret.encode("utf-8"))
