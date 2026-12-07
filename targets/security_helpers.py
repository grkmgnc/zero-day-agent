from pathlib import Path
from urllib.parse import urlparse

ALLOWED_REDIRECT_HOSTS: frozenset[str] = frozenset({"app.example.com", "portal.example.com"})


def is_safe_redirect_target(target_url: str) -> bool:
    """Validates that a redirect URL is relative or targets an allowlisted host."""
    if not target_url:
        return False
    parsed = urlparse(target_url)
    if not parsed.scheme and not parsed.netloc:
        return target_url.startswith("/") and not target_url.startswith("//")
    return parsed.scheme == "https" and parsed.hostname in ALLOWED_REDIRECT_HOSTS


def resolve_report_in_dir(base_dir: str, filename: str) -> Path:
    """Resolves a report path and enforces strict directory containment."""
    base_path = Path(base_dir).resolve()
    target_path = (base_path / filename).resolve()
    if not target_path.is_relative_to(base_path):
        raise ValueError("Invalid report path outside base directory.")
    return target_path
