"""Helpers shared by the API blueprints."""

from functools import wraps

from flask import current_app, g, jsonify, request


def services():
    return current_app.extensions["vault_services"]


def error(message: str, status: int, code: str | None = None, **extra):
    body = {"error": message}
    if code:
        body["code"] = code
    body.update(extra)
    return jsonify(body), status


def bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[len("Bearer "):].strip() or None
    return None


def json_body() -> dict:
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def require_session(view):
    """Reject the request unless it carries a live unlocked-session token.
    On success the vault key is available as g.vault_key for this request only."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        key = services().sessions.get_key(bearer_token())
        if key is None:
            return error("The vault is locked.", 401, "locked")
        g.vault_key = key
        return view(*args, **kwargs)

    return wrapper
