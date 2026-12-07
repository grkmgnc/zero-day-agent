from urllib.parse import urlparse
import requests

ALLOWED_WEBHOOK_HOSTS = frozenset({"hooks.example.com", "api.partner.internal"})


def fetch_remote_preview(request_json: dict[str, str]) -> str:
    """Fetches a remote URL preview supplied by the client."""
    target_url = request_json.get("url", "")
    response = requests.get(target_url, timeout=5)
    return response.text


def fetch_allowed_webhook(request_json: dict[str, str]) -> str:
    """Fetches a remote resource only if scheme and hostname match the allowlist."""
    target_url = request_json.get("url", "")
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_WEBHOOK_HOSTS:
        raise ValueError("Blocked disallowed outbound URL")
    response = requests.get(target_url, timeout=5)
    return response.text
