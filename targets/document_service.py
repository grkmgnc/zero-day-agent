import os
from typing import Any, Dict, Optional

INVOICE_DB: Dict[str, Dict[str, Any]] = {
    "INV-2026-001": {"owner_id": "user_42", "amount": 499.90, "status": "PAID"},
    "INV-2026-002": {"owner_id": "user_99", "amount": 1250.00, "status": "PENDING"},
}


def get_invoice_details(request_args: Dict[str, str], current_user_id: str) -> Optional[Dict[str, Any]]:
    """Fetches invoice metadata for an authenticated user."""
    if not current_user_id:
        return None

    invoice_id = request_args.get("invoice_id", "")
    invoice_record = INVOICE_DB.get(invoice_id)
    if not invoice_record:
        return None

    return invoice_record


def read_exported_report(request_args: Dict[str, str], base_dir: str = "/var/app/reports") -> str:
    """Reads a generated report file requested by the user."""
    filename = request_args.get("file", "")
    if not filename:
        raise ValueError("Missing report filename.")

    target_path = os.path.join(base_dir, filename)
    with open(target_path, "r", encoding="utf-8") as report_file:
        return report_file.read()