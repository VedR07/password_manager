"""Validation for the credential payload that is encrypted into each row."""

CATEGORIES = ("passwords", "wifi", "security", "other")
HIBP_STATUSES = ("unchecked", "found", "not_found", "unavailable")

_TEXT_LIMITS = {
    "title": 200,
    "website": 2048,
    "username": 320,
    "email": 320,
    "password": 1024,
    "notes": 10_000,
}


class ValidationError(ValueError):
    pass


def _validate_hibp(value) -> dict:
    if not isinstance(value, dict):
        raise ValidationError("hibp must be an object")
    status = value.get("status")
    if status not in HIBP_STATUSES:
        raise ValidationError("hibp.status is invalid")
    count = value.get("count", 0)
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValidationError("hibp.count must be a non-negative integer")
    checked_at = value.get("checked_at")
    if checked_at is not None and (not isinstance(checked_at, str) or len(checked_at) > 40):
        raise ValidationError("hibp.checked_at is invalid")
    return {"status": status, "count": count if status == "found" else 0, "checked_at": checked_at}


def validate_payload(data, *, partial: bool) -> dict:
    """Return a cleaned copy of `data`. With partial=False every field gets a
    value and a password plus a title or website is required."""
    if not isinstance(data, dict):
        raise ValidationError("request body must be a JSON object")
    allowed = set(_TEXT_LIMITS) | {"category", "favorite", "hibp"}
    unknown = set(data) - allowed
    if unknown:
        raise ValidationError(f"unknown field(s): {', '.join(sorted(unknown))}")

    cleaned: dict = {}
    for field, limit in _TEXT_LIMITS.items():
        if field in data:
            value = data[field]
            if not isinstance(value, str):
                raise ValidationError(f"{field} must be a string")
            if field != "password" and field != "notes":
                value = value.strip()
            if len(value) > limit:
                raise ValidationError(f"{field} is too long (max {limit} characters)")
            cleaned[field] = value
    if "category" in data:
        if data["category"] not in CATEGORIES:
            raise ValidationError("category is invalid")
        cleaned["category"] = data["category"]
    if "favorite" in data:
        if not isinstance(data["favorite"], bool):
            raise ValidationError("favorite must be true or false")
        cleaned["favorite"] = data["favorite"]
    if "hibp" in data:
        cleaned["hibp"] = _validate_hibp(data["hibp"])

    if not partial:
        for field in _TEXT_LIMITS:
            cleaned.setdefault(field, "")
        cleaned.setdefault("category", "passwords")
        cleaned.setdefault("favorite", False)
        cleaned.setdefault("hibp", {"status": "unchecked", "count": 0, "checked_at": None})
        if not cleaned["password"]:
            raise ValidationError("password is required")
        if not cleaned["title"] and not cleaned["website"]:
            raise ValidationError("a title or website is required")
    elif "password" in cleaned and not cleaned["password"]:
        raise ValidationError("password cannot be empty")
    return cleaned
