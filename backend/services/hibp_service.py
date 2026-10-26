"""Have I Been Pwned - Pwned Passwords range API client (k-anonymity).

Privacy boundary: this module only ever receives the first 5 hexadecimal
characters of a password's SHA-1 hash. The browser computes the SHA-1
locally, sends just the prefix here, and matches its own 35-character suffix
against the returned list locally. The password, the full hash and the suffix
never reach this server or HIBP.

A 5-hex-character prefix has 16^5 = 1,048,576 possible values, so each prefix
is shared by roughly a thousand breached hashes - HIBP cannot tell which (if
any) of them the user was checking.
"""

import re
import threading
import time

import requests

PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")
LINE_RE = re.compile(r"^([0-9A-F]{35}):(\d+)$")


class HibpError(Exception):
    """A lookup failed. `code` is one of: timeout, offline, rate_limited, unavailable, malformed."""

    def __init__(self, code: str, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


def normalize_prefix(prefix) -> str:
    if not isinstance(prefix, str):
        raise ValueError("prefix must be a string")
    prefix = prefix.strip().upper()
    if not PREFIX_RE.fullmatch(prefix):
        # Rejects full hashes, suffixes and raw passwords alike.
        raise ValueError("prefix must be exactly 5 hexadecimal characters")
    return prefix


def parse_range_response(text: str) -> dict[str, int]:
    """Parse `SUFFIX:COUNT` lines into {suffix: count}.

    Any malformed line invalidates the whole response: silently skipping lines
    could hide the user's suffix and wrongly report "not found".
    Padding entries (count 0, added by the Add-Padding header) are dropped.
    Duplicate suffixes keep the highest count.
    """
    if not isinstance(text, str):
        raise HibpError("malformed", "unexpected response from HIBP")
    results: dict[str, int] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = LINE_RE.fullmatch(line.upper())
        if not match:
            raise HibpError("malformed", "HIBP returned a malformed response")
        suffix, count = match.group(1), int(match.group(2))
        if count > 0:
            results[suffix] = max(count, results.get(suffix, 0))
    return results


class HibpClient:
    def __init__(self, base_url: str, timeout: float, user_agent: str, add_padding: bool,
                 cache_seconds: int = 900, http=None, clock=time.time):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.user_agent = user_agent
        self.add_padding = add_padding
        self.cache_seconds = cache_seconds
        self.http = http or requests.Session()
        self.clock = clock
        # Cache is keyed by prefix only (public, non-identifying information).
        self._cache: dict[str, tuple[float, dict[str, int]]] = {}
        self._lock = threading.Lock()

    def range(self, prefix: str) -> dict[str, int]:
        prefix = normalize_prefix(prefix)
        now = self.clock()
        with self._lock:
            cached = self._cache.get(prefix)
            if cached and now - cached[0] < self.cache_seconds:
                return cached[1]

        headers = {"User-Agent": self.user_agent}
        if self.add_padding:
            headers["Add-Padding"] = "true"
        try:
            response = self.http.get(f"{self.base_url}/range/{prefix}", headers=headers, timeout=self.timeout)
        except requests.Timeout as exc:
            raise HibpError("timeout", "Have I Been Pwned did not respond in time") from exc
        except requests.RequestException as exc:
            raise HibpError("offline", "Could not reach Have I Been Pwned") from exc

        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            raise HibpError("rate_limited", "Have I Been Pwned rate limit reached",
                            int(retry_after) if retry_after and retry_after.isdigit() else None)
        if response.status_code != 200:
            raise HibpError("unavailable", f"Have I Been Pwned returned HTTP {response.status_code}")

        entries = parse_range_response(response.text)
        with self._lock:
            self._cache[prefix] = (now, entries)
        return entries
