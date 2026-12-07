import base64
import json
import pickle
from typing import Any


def load_session_cookie_unsafe(request_cookies: dict[str, str]) -> Any:
    """Deserializes a base64-encoded session payload from cookies."""
    raw_cookie = request_cookies.get("session_blob", "")
    decoded = base64.b64decode(raw_cookie)
    return pickle.loads(decoded)


def load_session_cookie_safe(request_cookies: dict[str, str]) -> dict[str, Any]:
    """Deserializes a base64-encoded JSON session payload safely."""
    raw_cookie = request_cookies.get("session_blob", "")
    decoded = base64.b64decode(raw_cookie).decode("utf-8")
    data = json.loads(decoded)
    if not isinstance(data, dict):
        raise ValueError("Invalid session payload")
    return data
