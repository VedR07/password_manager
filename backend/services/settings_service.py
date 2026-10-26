"""Non-secret application preferences (needed before unlock, e.g. theme)."""

from models.credential import ValidationError
from services.database import Database

THEMES = ("system", "light", "dark")
AUTO_LOCK_OPTIONS = (0, 60, 300, 900, 1800)  # 0 = immediately (when the app is hidden)
CLIPBOARD_OPTIONS = (0, 15, 30, 60, 120)  # 0 = never clear
MAX_ATTEMPT_RANGE = (3, 10)


def _row_to_dict(row) -> dict:
    return {
        "theme": row["theme"],
        "auto_lock_seconds": row["auto_lock_seconds"],
        "lock_on_hide": bool(row["lock_on_hide"]),
        "clipboard_seconds": row["clipboard_seconds"],
        "max_attempts": row["max_attempts"],
    }


class SettingsService:
    def __init__(self, db: Database):
        self.db = db

    def get(self) -> dict:
        with self.db.connect() as conn:
            return _row_to_dict(conn.execute("SELECT * FROM settings WHERE id = 1").fetchone())

    def update(self, changes) -> dict:
        if not isinstance(changes, dict):
            raise ValidationError("request body must be a JSON object")
        updates = {}
        for field, value in changes.items():
            if field == "theme":
                if value not in THEMES:
                    raise ValidationError("theme is invalid")
            elif field == "auto_lock_seconds":
                if value not in AUTO_LOCK_OPTIONS or isinstance(value, bool):
                    raise ValidationError("auto-lock option is invalid")
            elif field == "lock_on_hide":
                if not isinstance(value, bool):
                    raise ValidationError("lock_on_hide must be true or false")
                value = int(value)
            elif field == "clipboard_seconds":
                if value not in CLIPBOARD_OPTIONS or isinstance(value, bool):
                    raise ValidationError("clipboard timeout is invalid")
            elif field == "max_attempts":
                low, high = MAX_ATTEMPT_RANGE
                if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
                    raise ValidationError(f"max attempts must be between {low} and {high}")
            else:
                raise ValidationError(f"unknown setting: {field}")
            updates[field] = value
        if updates:
            assignments = ", ".join(f"{field} = :{field}" for field in updates)  # field names are whitelisted above
            with self.db.connect() as conn:
                conn.execute(f"UPDATE settings SET {assignments} WHERE id = 1", updates)
        return self.get()
