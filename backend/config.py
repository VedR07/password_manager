"""Runtime configuration, read from environment variables (see .env.example).

No secret keys live here: every cryptographic key in this application is
derived from the user's PIN at unlock time or generated randomly.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str, default: Path) -> str:
    """Paths from the environment are resolved relative to the backend folder."""
    value = os.getenv(name)
    path = Path(value) if value else default
    return str(path if path.is_absolute() else (BASE_DIR / path).resolve())


class Config:
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5000"))

    DATABASE_PATH = _env_path("DATABASE_PATH", BASE_DIR / "instance" / "vault.db")
    # PostgreSQL DSN injected by Render (or any host). When set, overrides DATABASE_PATH.
    DATABASE_URL = os.getenv("DATABASE_URL", "")
    FRONTEND_DIST = _env_path("FRONTEND_DIST", BASE_DIR.parent / "frontend" / "dist")

    # PBKDF2-HMAC-SHA256 work factor. 600,000 follows the OWASP Password
    # Storage Cheat Sheet recommendation for PBKDF2-SHA256.
    KDF_ITERATIONS = int(os.getenv("KDF_ITERATIONS", "600000"))

    HIBP_BASE_URL = os.getenv("HIBP_BASE_URL", "https://api.pwnedpasswords.com").rstrip("/")
    HIBP_TIMEOUT_SECONDS = float(os.getenv("HIBP_TIMEOUT_SECONDS", "8"))
    HIBP_USER_AGENT = os.getenv("HIBP_USER_AGENT", "SecurePasswordVault/1.0 (academic password-security project)")
    # Add-Padding makes every range response a similar size so a network
    # observer cannot infer the prefix from the response length.
    HIBP_ADD_PADDING = _env_bool("HIBP_ADD_PADDING", True)
    HIBP_CACHE_SECONDS = int(os.getenv("HIBP_CACHE_SECONDS", "900"))

    # Hostnames accepted in the Host header (DNS-rebinding protection).
    # RENDER_EXTERNAL_HOSTNAME is auto-injected by Render (e.g. my-app.onrender.com).
    # EXTRA_ALLOWED_HOSTNAMES can be a comma-separated list for custom domains.
    ALLOWED_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}
    _render_host = os.getenv("RENDER_EXTERNAL_HOSTNAME", "")
    if _render_host:
        ALLOWED_HOSTNAMES.add(_render_host)
    _extra = os.getenv("EXTRA_ALLOWED_HOSTNAMES", "")
    if _extra:
        ALLOWED_HOSTNAMES |= {h.strip() for h in _extra.split(",") if h.strip()}

    MAX_CONTENT_LENGTH = 8 * 1024 * 1024
