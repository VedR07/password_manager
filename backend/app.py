"""Secure Password Vault - Flask application.

Run with `python app.py`. The server binds to 127.0.0.1 only and, when the
frontend has been built (`npm run build`), also serves the web app.
"""

import logging
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from config import Config
from routes import auth, hibp, settings, vault
from services.database import Database, DatabaseError
from services.hibp_service import HibpClient
from services.session_service import SessionStore
from services.settings_service import SettingsService
from services.vault_service import VaultService

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    "form-action 'self'"
)


def _hostname(host: str) -> str:
    """Strip the port from a Host header value ("[::1]:5000" -> "::1")."""
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def create_app(config: type = Config, *, hibp_http=None, clock=None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config.from_object(config)

    db = (
        Database(url=config.DATABASE_URL)
        if config.DATABASE_URL
        else Database(path=config.DATABASE_PATH)
    )
    clock_kwargs = {"clock": clock} if clock else {}
    app.extensions["vault_services"] = SimpleNamespace(
        db=db,
        vault=VaultService(db, config.KDF_ITERATIONS, **clock_kwargs),
        sessions=SessionStore(**clock_kwargs),
        settings=SettingsService(db),
        hibp=HibpClient(config.HIBP_BASE_URL, config.HIBP_TIMEOUT_SECONDS, config.HIBP_USER_AGENT,
                        config.HIBP_ADD_PADDING, config.HIBP_CACHE_SECONDS, http=hibp_http, **clock_kwargs),
    )

    for blueprint in (auth.bp, vault.bp, hibp.bp, settings.bp):
        app.register_blueprint(blueprint)

    @app.before_request
    def reject_foreign_hosts():
        # DNS-rebinding protection: this service is only reachable as localhost.
        if _hostname(request.host) not in config.ALLOWED_HOSTNAMES:
            return jsonify({"error": "Forbidden host."}), 403

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(DatabaseError)
    def database_error(_exc):
        return jsonify({"error": "The vault database could not be accessed.", "code": "database_error"}), 500

    @app.errorhandler(HTTPException)
    def http_error(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": exc.description or exc.name, "code": "http_error"}), exc.code
        return exc

    @app.errorhandler(Exception)
    def unexpected_error(exc):
        # Log the exception type only - never request bodies, which may hold secrets.
        app.logger.error("Unhandled %s on %s %s", type(exc).__name__, request.method, request.path)
        return jsonify({"error": "Something went wrong. Please try again.", "code": "internal_error"}), 500

    dist = Path(config.FRONTEND_DIST)

    @app.get("/", defaults={"path": ""})
    @app.get("/<path:path>")
    def frontend(path):
        if path.startswith("api/"):
            return jsonify({"error": "Not found.", "code": "not_found"}), 404
        if not (dist / "index.html").exists():
            return ("Frontend not built. Run `npm run build` in ../frontend, or use `npm run dev` "
                    "and open http://localhost:5173."), 503
        if path and (dist / path).is_file():
            return send_from_directory(dist, path)
        return send_from_directory(dist, "index.html")

    return app


if __name__ == "__main__":
    # Access logs contain only method + path (no bodies, no secrets); keep them quiet.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    application = create_app()
    print(f"Secure Password Vault running at http://{Config.HOST}:{Config.PORT}")
    application.run(host=Config.HOST, port=Config.PORT, debug=False)
