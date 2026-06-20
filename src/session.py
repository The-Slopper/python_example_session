"""
Safe object serialization using JSON and dataclasses.

Reference: OWASP Deserialization Cheat Sheet
https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
"""

import json
import hmac
import hashlib
import base64
from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional


SECRET_KEY = b"change-me-in-production"


@dataclass
class UserSession:
    user_id: int
    email: str
    role: str
    expires_at: float


def serialize_session(session: UserSession) -> str:
    """Serialize a session to a signed JSON string."""
    payload = json.dumps(asdict(session), separators=(",", ":"))
    signature = _sign(payload)
    token = base64.urlsafe_b64encode(
        f"{payload}.{signature}".encode()
    ).decode()
    return token


def deserialize_session(token: str) -> Optional[UserSession]:
    """
    Deserialize and verify a session token.

    Verifies the HMAC signature before deserializing — rejects any
    token where the payload was tampered with.
    """
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        payload_str, signature = raw.rsplit(".", 1)
    except Exception:
        return None

    expected = _sign(payload_str)
    if not hmac.compare_digest(expected, signature):
        return None

    try:
        data: Dict[str, Any] = json.loads(payload_str)
        return UserSession(
            user_id=int(data["user_id"]),
            email=str(data["email"]),
            role=str(data["role"]),
            expires_at=float(data["expires_at"]),
        )
    except (KeyError, ValueError, TypeError):
        return None


def _sign(payload: str) -> str:
    return hmac.new(SECRET_KEY, payload.encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Cache layer — same pattern applied to cached objects
# ---------------------------------------------------------------------------

def cache_put(cache: Dict, key: str, value: Any) -> None:
    """Store a JSON-serializable value in the cache."""
    cache[key] = json.dumps(value)


def cache_get(cache: Dict, key: str) -> Optional[Any]:
    """Retrieve and parse a cached value."""
    raw = cache.get(key)
    if raw is None:
        return None
    return json.loads(raw)
