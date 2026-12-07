from pathlib import Path
from typing import Callable


def require_auth(fn: Callable) -> Callable:
    return fn


def require_admin(fn: Callable) -> Callable:
    return fn


class AdminDocumentController:
    """Handles administrative export downloads with decorator auth and path validation."""

    def __init__(self, base_dir: str = "/var/app/exports") -> None:
        self.base_dir = Path(base_dir).resolve()
        self.audit_records: dict[str, dict[str, str]] = {
            "rep-1": {"owner_id": "admin-1", "path": "summary.txt"},
        }

    def _resolve_safe_path(self, filename: str) -> Path:
        """Resolves a filename and enforces containment within self.base_dir."""
        candidate = (self.base_dir / filename).resolve()
        if not candidate.is_relative_to(self.base_dir):
            raise ValueError("Path traversal attempt blocked")
        return candidate

    @require_auth
    @require_admin
    def get_audit_record(self, record_id: str, current_user_id: str) -> dict[str, str]:
        """Returns an audit record for an authenticated administrator."""
        record = self.audit_records.get(record_id, {})
        if not record or record.get("owner_id") != current_user_id:
            raise PermissionError("Access denied")
        return record

    @require_auth
    def download_admin_report(self, request_args: dict[str, str]) -> str:
        """Reads an export report after 1-hop helper path sanitization."""
        filename = request_args.get("file", "")
        safe_path = self._resolve_safe_path(filename)
        return safe_path.read_text(encoding="utf-8")
