"""k-anonymity proxy for the HIBP Pwned Passwords range API.

Accepts ONLY a 5-character SHA-1 prefix and returns every suffix HIBP knows
for that prefix. The browser performs the suffix match itself.
"""

from flask import Blueprint, jsonify

from routes.common import error, json_body, require_session, services
from services.hibp_service import HibpError, normalize_prefix

bp = Blueprint("hibp", __name__, url_prefix="/api/hibp")

_STATUS_FOR_CODE = {"rate_limited": 429, "timeout": 504, "offline": 502, "unavailable": 502, "malformed": 502}


@bp.post("/check")
@require_session  # prevents other local web pages using this as an open proxy
def check():
    body = json_body()
    if set(body) != {"prefix"}:
        return error("Send only the 5-character SHA-1 prefix.", 400, "invalid_prefix")
    try:
        prefix = normalize_prefix(body["prefix"])
    except ValueError:
        return error("Send only the 5-character SHA-1 prefix.", 400, "invalid_prefix")
    try:
        entries = services().hibp.range(prefix)
    except HibpError as exc:
        return error(str(exc) + ".", _STATUS_FOR_CODE.get(exc.code, 502), exc.code, retry_after=exc.retry_after)
    return jsonify({"prefix": prefix, "count": len(entries), "suffixes": entries})
