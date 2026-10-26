"""Application preferences. Reading is allowed while locked (the lock screen
needs the theme); changing them requires an unlocked session."""

from flask import Blueprint, jsonify, request

from models.credential import ValidationError
from routes.common import error, require_session, services
from services.session_service import server_idle_timeout

bp = Blueprint("settings", __name__, url_prefix="/api/settings")


@bp.get("")
def get_settings():
    return jsonify(services().settings.get())


@bp.put("")
@require_session
def update_settings():
    s = services()
    try:
        settings = s.settings.update(request.get_json(silent=True))
    except ValidationError as exc:
        return error(str(exc), 400, "invalid_settings")
    s.sessions.set_idle_timeout(server_idle_timeout(settings["auto_lock_seconds"]))
    return jsonify(settings)
