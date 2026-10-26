"""Encrypted credential CRUD plus encrypted export/import.

Credential passwords reach this local service only to be encrypted for
storage (over the loopback interface). All password analysis - strength
maths, SHA-1, breach matching and reuse detection - happens in the browser.
"""

from flask import Blueprint, g, jsonify, request

from models.credential import ValidationError
from routes.common import error, json_body, require_session, services
from services.vault_service import CorruptVault, CredentialNotFound, InvalidExport

bp = Blueprint("vault", __name__, url_prefix="/api/vault")


@bp.get("/credentials")
@require_session
def list_credentials():
    return jsonify({"credentials": services().vault.list_credentials(g.vault_key)})


@bp.post("/credentials")
@require_session
def create_credential():
    try:
        credential = services().vault.create_credential(g.vault_key, request.get_json(silent=True))
    except ValidationError as exc:
        return error(str(exc), 400, "invalid_credential")
    return jsonify({"credential": credential}), 201


@bp.get("/credentials/<credential_id>")
@require_session
def get_credential(credential_id):
    try:
        return jsonify({"credential": services().vault.get_credential(g.vault_key, credential_id)})
    except CredentialNotFound:
        return error("Credential not found.", 404, "not_found")


@bp.put("/credentials/<credential_id>")
@require_session
def update_credential(credential_id):
    """Partial update: only the supplied fields change."""
    try:
        credential = services().vault.update_credential(g.vault_key, credential_id, request.get_json(silent=True))
    except ValidationError as exc:
        return error(str(exc), 400, "invalid_credential")
    except CredentialNotFound:
        return error("Credential not found.", 404, "not_found")
    except CorruptVault:
        return error("This credential could not be decrypted.", 409, "corrupt")
    return jsonify({"credential": credential})


@bp.delete("/credentials/<credential_id>")
@require_session
def delete_credential(credential_id):
    try:
        services().vault.delete_credential(credential_id)
    except CredentialNotFound:
        return error("Credential not found.", 404, "not_found")
    return jsonify({"deleted": True})


@bp.get("/export")
@require_session
def export_vault():
    return jsonify(services().vault.export_vault())


@bp.post("/import")
@require_session
def import_vault():
    body = json_body()
    try:
        count = services().vault.import_vault(g.vault_key, body.get("export"), body.get("pin"))
    except InvalidExport as exc:
        return error(str(exc).capitalize() + ".", 400, "invalid_export")
    return jsonify({"imported": count})
