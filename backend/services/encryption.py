"""AES-256-GCM authenticated encryption.

Every encryption uses a fresh random 96-bit nonce. GCM's tag authenticates
both the ciphertext and the associated data (AAD); we bind each credential's
ciphertext to its row id through the AAD so ciphertexts cannot be swapped
between rows without detection.

Random nonces are safe here because of the birthday bound: the chance of a
96-bit nonce repeating stays negligible (< 2^-32) for fewer than 2^32
encryptions under one key - far beyond any personal vault.
"""

import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12
KEY_BYTES = 32


class DecryptionError(Exception):
    """Raised when a ciphertext fails authentication (wrong key, tampering or corruption)."""


def generate_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    if len(key) != KEY_BYTES:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise DecryptionError("invalid key or nonce length")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("authentication failed") from exc


def encrypt_json(key: bytes, payload: dict, aad: bytes) -> tuple[bytes, bytes]:
    return encrypt(key, json.dumps(payload, separators=(",", ":")).encode("utf-8"), aad)


def decrypt_json(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> dict:
    raw = decrypt(key, nonce, ciphertext, aad)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("decrypted payload is not valid JSON") from exc
    if not isinstance(value, dict):
        raise DecryptionError("decrypted payload has unexpected shape")
    return value
