import hashlib
import hmac
from typing import Dict

SERVICE_TOKENS: Dict[str, str] = {
    "billing-worker": "9f86d081884c7d659a2feaa0c55ad015",
    "audit-worker": "4b227777d4dd1fc61c6f884f48641d02",
}


def verify_api_token(service_name: str, request_headers: Dict[str, str]) -> bool:
    """Validates an incoming service bearer token from HTTP request headers."""
    provided_token = request_headers.get("X-Service-Token", "")
    expected_token = SERVICE_TOKENS.get(service_name)

    if not expected_token or not provided_token:
        return False

    return provided_token == expected_token


def verify_webhook_signature(payload: bytes, request_headers: Dict[str, str], secret_key: bytes) -> bool:
    """Validates an HMAC-SHA256 webhook signature in constant time."""
    provided_signature = request_headers.get("X-Signature-SHA256", "")
    if not provided_signature:
        return False

    expected_signature = hmac.new(secret_key, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_signature, expected_signature)