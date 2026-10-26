"""HIBP range parsing and the k-anonymity privacy boundary."""

import hashlib

import pytest
import requests

from services.hibp_service import HibpError, normalize_prefix, parse_range_response
from tests.conftest import FakeResponse

# SHA-1("password") - the documented example in the HIBP API docs.
PASSWORD_SHA1 = hashlib.sha1(b"password").hexdigest().upper()
PREFIX, SUFFIX = PASSWORD_SHA1[:5], PASSWORD_SHA1[5:]


def test_known_sha1_vector():
    assert PASSWORD_SHA1 == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_parse_matching_and_non_matching():
    body = f"{SUFFIX}:52372427\r\n0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n"
    parsed = parse_range_response(body)
    assert parsed[SUFFIX] == 52372427
    assert "F" * 35 not in parsed


def test_parse_drops_padding_and_blank_lines():
    body = f"\n{SUFFIX}:10\n{'A' * 35}:0\n\n"
    assert parse_range_response(body) == {SUFFIX: 10}


def test_parse_duplicates_keep_highest():
    assert parse_range_response(f"{SUFFIX}:5\n{SUFFIX}:9\n{SUFFIX}:2") == {SUFFIX: 9}


def test_parse_lowercase_accepted():
    assert parse_range_response(f"{SUFFIX.lower()}:4") == {SUFFIX: 4}


@pytest.mark.parametrize("body", ["<html>error</html>", f"{SUFFIX}", f"{SUFFIX}:abc", f"{SUFFIX[:-1]}:3",
                                  f"{SUFFIX}:3\ngarbage"])
def test_parse_malformed_rejected(body):
    with pytest.raises(HibpError) as info:
        parse_range_response(body)
    assert info.value.code == "malformed"


@pytest.mark.parametrize("value", ["5baa6", " 5BAA6 "])
def test_normalize_prefix_ok(value):
    assert normalize_prefix(value) == "5BAA6"


@pytest.mark.parametrize("value", ["password", PASSWORD_SHA1, SUFFIX, "5BAA", "5BAA6X", "ZZZZZ", 12345, None])
def test_normalize_prefix_rejects_everything_else(value):
    with pytest.raises(ValueError):
        normalize_prefix(value)


# ---------------------------------------------------------- API privacy
def test_route_sends_only_prefix_to_hibp(client, unlocked, fake_http):
    fake_http.response = FakeResponse(200, f"{SUFFIX}:52372427\n{'B' * 35}:0\n")
    response = client.post("/api/hibp/check", json={"prefix": PREFIX}, headers=unlocked)
    assert response.status_code == 200
    body = response.get_json()
    assert body["suffixes"] == {SUFFIX: 52372427}

    assert len(fake_http.calls) == 1
    call = fake_http.calls[0]
    assert call["url"] == f"https://api.pwnedpasswords.com/range/{PREFIX}"
    assert SUFFIX not in call["url"] and PASSWORD_SHA1 not in call["url"]
    assert call["url"].rsplit("/", 1)[1] == PREFIX
    assert call["headers"]["User-Agent"]
    assert call["headers"]["Add-Padding"] == "true"
    assert call["timeout"]


@pytest.mark.parametrize("payload", [
    {"prefix": PASSWORD_SHA1},           # full hash
    {"prefix": "password"},              # raw password
    {"prefix": PREFIX, "suffix": SUFFIX},  # extra data
    {"password": "password"},
    {},
])
def test_route_rejects_anything_but_a_prefix(client, unlocked, fake_http, payload):
    response = client.post("/api/hibp/check", json=payload, headers=unlocked)
    assert response.status_code == 400
    assert fake_http.calls == []


def test_route_caches_by_prefix(client, unlocked, fake_http):
    fake_http.response = FakeResponse(200, f"{SUFFIX}:1")
    client.post("/api/hibp/check", json={"prefix": PREFIX}, headers=unlocked)
    client.post("/api/hibp/check", json={"prefix": PREFIX.lower()}, headers=unlocked)
    assert len(fake_http.calls) == 1


@pytest.mark.parametrize("exception,code,status", [
    (requests.Timeout(), "timeout", 504),
    (requests.ConnectionError(), "offline", 502),
])
def test_route_network_failures(client, unlocked, fake_http, exception, code, status):
    fake_http.exception = exception
    response = client.post("/api/hibp/check", json={"prefix": PREFIX}, headers=unlocked)
    assert response.status_code == status and response.get_json()["code"] == code


def test_route_rate_limited(client, unlocked, fake_http):
    fake_http.response = FakeResponse(429, "", {"Retry-After": "2"})
    response = client.post("/api/hibp/check", json={"prefix": PREFIX}, headers=unlocked)
    assert response.status_code == 429
    assert response.get_json() == {"error": "Have I Been Pwned rate limit reached.", "code": "rate_limited",
                                   "retry_after": 2}


def test_route_server_error_and_malformed(client, unlocked, fake_http):
    fake_http.response = FakeResponse(503, "")
    assert client.post("/api/hibp/check", json={"prefix": PREFIX}, headers=unlocked).get_json()["code"] == "unavailable"
    fake_http.response = FakeResponse(200, "<html>captcha</html>")
    assert client.post("/api/hibp/check", json={"prefix": "ABCDE"}, headers=unlocked).get_json()["code"] == "malformed"
