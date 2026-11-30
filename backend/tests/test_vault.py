"""Vault storage, PIN handling, lockout, sessions and API behaviour."""

import sqlite3

from tests.conftest import SECRET_PASSWORD, TEST_PIN


def _create(client, headers, **overrides):
    body = {"title": "Example", "website": "example.com", "username": "zq-username-marker", "password": SECRET_PASSWORD,
            "notes": "private note marker", "category": "passwords"}
    body.update(overrides)
    response = client.post("/api/vault/credentials", json=body, headers=headers)
    assert response.status_code == 201, response.get_json()
    return response.get_json()["credential"]


def _db_bytes(app) -> bytes:
    path = app.extensions["vault_services"].db.path
    with open(path, "rb") as fh:
        data = fh.read()
    for suffix in ("-wal", "-journal"):
        try:
            with open(path + suffix, "rb") as fh:
                data += fh.read()
        except FileNotFoundError:
            pass
    return data


# ------------------------------------------------------------------ setup
def test_status_before_setup(client):
    assert client.get("/api/auth/status").get_json()["initialized"] is False


def test_setup_rejects_invalid_pins(client):
    for pin in ["12", "abcd", "12345678901234", "", None, "12 34"]:
        assert client.post("/api/auth/setup", json={"pin": pin}).status_code == 400


def test_setup_only_once(client, unlocked):
    assert client.post("/api/auth/setup", json={"pin": "999999"}).status_code == 409


def test_pin_is_not_stored_in_plaintext(app, unlocked):
    data = _db_bytes(app)
    assert TEST_PIN.encode() not in data


# --------------------------------------------------------------- storage
def test_passwords_and_notes_not_stored_in_plaintext(app, client, unlocked):
    _create(client, unlocked)
    data = _db_bytes(app)
    assert SECRET_PASSWORD.encode() not in data
    assert b"private note marker" not in data
    assert b"zq-username-marker" not in data


def test_crud_round_trip(client, unlocked):
    created = _create(client, unlocked)
    listed = client.get("/api/vault/credentials", headers=unlocked).get_json()["credentials"]
    assert [c["id"] for c in listed] == [created["id"]]
    assert listed[0]["password"] == SECRET_PASSWORD
    assert listed[0]["hibp"]["status"] == "unchecked"

    updated = client.put(f"/api/vault/credentials/{created['id']}", json={"favorite": True, "notes": "n2"},
                         headers=unlocked).get_json()["credential"]
    assert updated["favorite"] is True and updated["notes"] == "n2" and updated["password"] == SECRET_PASSWORD

    assert client.delete(f"/api/vault/credentials/{created['id']}", headers=unlocked).status_code == 200
    assert client.get("/api/vault/credentials", headers=unlocked).get_json()["credentials"] == []
    assert client.get(f"/api/vault/credentials/{created['id']}", headers=unlocked).status_code == 404


def test_password_change_resets_breach_result(client, unlocked):
    created = _create(client, unlocked, hibp={"status": "not_found", "count": 0, "checked_at": "2026-01-01T00:00:00Z"})
    assert created["hibp"]["status"] == "not_found"
    updated = client.put(f"/api/vault/credentials/{created['id']}", json={"password": "a-new-password"},
                         headers=unlocked).get_json()["credential"]
    assert updated["hibp"]["status"] == "unchecked"
    assert updated["password_updated_at"] >= created["password_updated_at"]


def test_credential_validation(client, unlocked):
    bad = [
        {"title": "x"},  # missing password
        {"password": "x"},  # missing title/website
        {"title": "x", "password": "y", "category": "bogus"},
        {"title": "x", "password": "y", "favorite": "yes"},
        {"title": "x", "password": "y", "unknown": 1},
        {"title": "x", "password": "y", "hibp": {"status": "hacked"}},
    ]
    for body in bad:
        assert client.post("/api/vault/credentials", json=body, headers=unlocked).status_code == 400


def test_ciphertext_bound_to_row(app, client, unlocked):
    """Swapping ciphertexts between rows is detected by the GCM associated data."""
    a = _create(client, unlocked, title="A")
    b = _create(client, unlocked, title="B")
    with sqlite3.connect(app.extensions["vault_services"].db.path) as conn:
        row_a = conn.execute("SELECT nonce, ciphertext FROM credentials WHERE id = ?", (a["id"],)).fetchone()
        conn.execute("UPDATE credentials SET nonce = ?, ciphertext = ? WHERE id = ?", (*row_a, b["id"]))
    creds = {c["id"]: c for c in client.get("/api/vault/credentials", headers=unlocked).get_json()["credentials"]}
    assert creds[a["id"]]["title"] == "A"
    assert creds[b["id"]].get("corrupt") is True


# ------------------------------------------------------------ auth/lock
def test_requires_session(client, unlocked):
    for method, url in [("get", "/api/vault/credentials"), ("post", "/api/vault/credentials"),
                        ("get", "/api/vault/export"), ("post", "/api/hibp/check"), ("put", "/api/settings")]:
        assert getattr(client, method)(url, json={}).status_code == 401
        assert getattr(client, method)(url, json={}, headers={"Authorization": "Bearer nope"}).status_code == 401


def test_lock_then_unlock_persists_data(client, unlocked):
    _create(client, unlocked)
    client.post("/api/auth/lock", headers=unlocked)
    assert client.get("/api/vault/credentials", headers=unlocked).status_code == 401
    token = client.post("/api/auth/unlock", json={"pin": TEST_PIN}).get_json()["token"]
    creds = client.get("/api/vault/credentials", headers={"Authorization": f"Bearer {token}"}).get_json()
    assert creds["credentials"][0]["password"] == SECRET_PASSWORD


def test_wrong_pin_fails_and_counts_down(client, unlocked):
    response = client.post("/api/auth/unlock", json={"pin": "000000"})
    assert response.status_code == 401
    assert response.get_json()["remaining_attempts"] == 4


def test_lockout_after_max_attempts(client, clock, unlocked):
    for _ in range(4):
        client.post("/api/auth/unlock", json={"pin": "000000"})
    fifth = client.post("/api/auth/unlock", json={"pin": "000000"}).get_json()
    assert fifth["remaining_attempts"] == 0 and fifth["lockout_seconds"] == 30

    # Even the correct PIN is refused during lockout (no KDF work is done).
    locked = client.post("/api/auth/unlock", json={"pin": TEST_PIN})
    assert locked.status_code == 429 and locked.get_json()["code"] == "locked_out"

    clock.advance(31)
    sixth = client.post("/api/auth/unlock", json={"pin": "000000"}).get_json()
    assert sixth["lockout_seconds"] == 60  # progressive: doubles each further failure

    clock.advance(61)
    assert client.post("/api/auth/unlock", json={"pin": TEST_PIN}).status_code == 200
    assert client.get("/api/auth/status").get_json()["failed_attempts"] == 0


def test_lockout_is_capped(client, clock, unlocked):
    from services.vault_service import MAX_LOCKOUT_SECONDS, lockout_duration

    assert lockout_duration(4, 5) == 0
    assert lockout_duration(50, 5) == MAX_LOCKOUT_SECONDS


def test_server_side_auto_lock(client, clock, unlocked):
    from services.session_service import server_idle_timeout
    client.put("/api/settings", json={"auto_lock_seconds": 60}, headers=unlocked)
    timeout = server_idle_timeout(60)
    # Advance past the full idle timeout without touching the session in between
    # (any successful request resets last_seen, so we go straight over the limit).
    clock.advance(timeout + 1)
    assert client.post("/api/auth/ping", headers=unlocked).status_code == 401


def test_change_pin(client, unlocked):
    _create(client, unlocked)
    assert client.post("/api/auth/change-pin", json={"current_pin": "111111", "new_pin": "2468"},
                       headers=unlocked).status_code == 401
    assert client.post("/api/auth/change-pin", json={"current_pin": TEST_PIN, "new_pin": "12"},
                       headers=unlocked).status_code == 400
    assert client.post("/api/auth/change-pin", json={"current_pin": TEST_PIN, "new_pin": "2468"},
                       headers=unlocked).status_code == 200
    assert client.post("/api/auth/unlock", json={"pin": TEST_PIN}).status_code == 401
    token = client.post("/api/auth/unlock", json={"pin": "2468"}).get_json()["token"]
    creds = client.get("/api/vault/credentials", headers={"Authorization": f"Bearer {token}"}).get_json()
    assert creds["credentials"][0]["password"] == SECRET_PASSWORD


def test_reset_requires_pin(client, unlocked):
    _create(client, unlocked)
    assert client.post("/api/auth/reset", json={"pin": "000000"}, headers=unlocked).status_code == 401
    assert client.post("/api/auth/reset", json={"pin": TEST_PIN}, headers=unlocked).status_code == 200
    assert client.get("/api/auth/status").get_json()["initialized"] is False


# -------------------------------------------------------- export/import
def test_export_is_encrypted_and_importable(client, unlocked):
    _create(client, unlocked)
    export = client.get("/api/vault/export", headers=unlocked).get_json()
    assert SECRET_PASSWORD not in str(export) and TEST_PIN not in str(export)

    assert client.post("/api/vault/import", json={"export": export, "pin": "000000"},
                       headers=unlocked).status_code == 400
    response = client.post("/api/vault/import", json={"export": export, "pin": TEST_PIN}, headers=unlocked)
    assert response.get_json()["imported"] == 1
    creds = client.get("/api/vault/credentials", headers=unlocked).get_json()["credentials"]
    assert len(creds) == 2 and all(c["password"] == SECRET_PASSWORD for c in creds)


def test_import_rejects_garbage(client, unlocked):
    for export in [None, {}, {"format": "other"}, {"format": "secure-password-vault-export", "version": 1}]:
        assert client.post("/api/vault/import", json={"export": export, "pin": TEST_PIN},
                           headers=unlocked).status_code == 400


# ------------------------------------------------------------- settings
def test_settings_validation(client, unlocked):
    assert client.get("/api/settings").get_json()["theme"] == "system"
    assert client.put("/api/settings", json={"theme": "dark", "clipboard_seconds": 60},
                      headers=unlocked).get_json()["theme"] == "dark"
    for body in [{"theme": "neon"}, {"auto_lock_seconds": 7}, {"max_attempts": 99}, {"bogus": 1}]:
        assert client.put("/api/settings", json=body, headers=unlocked).status_code == 400


def test_configurable_max_attempts(client, unlocked):
    client.put("/api/settings", json={"max_attempts": 3}, headers=unlocked)
    for _ in range(2):
        client.post("/api/auth/unlock", json={"pin": "000000"})
    assert client.post("/api/auth/unlock", json={"pin": "000000"}).get_json()["lockout_seconds"] == 30


# ---------------------------------------------------------- hardening
def test_foreign_host_rejected(client):
    assert client.get("/api/auth/status", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/api/auth/status", headers={"Host": "127.0.0.1:5000"}).status_code == 200


def test_security_headers(client):
    response = client.get("/api/auth/status")
    assert response.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_errors_do_not_leak_details(client, unlocked):
    response = client.post("/api/vault/credentials", data="not json", headers={**unlocked, "Content-Type": "application/json"})
    assert response.status_code == 400
    assert "Traceback" not in response.get_data(as_text=True)
