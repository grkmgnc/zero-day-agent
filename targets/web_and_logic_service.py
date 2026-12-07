import hashlib
import xml.etree.ElementTree as ET
from typing import Dict

from flask import redirect, render_template_string
from security_helpers import is_safe_redirect_target, resolve_report_in_dir

WALLET_BALANCES: Dict[str, float] = {"user_1": 500.0, "user_2": 150.0}


def render_greeting_unsafe(request_args: Dict[str, str]) -> str:
    """Renders a greeting banner using untrusted user input directly in a template."""
    username = request_args.get("name", "guest")
    template = f"<h1>Hello, {username}!</h1>"
    return render_template_string(template)


def parse_invoice_xml_unsafe(request_body: str) -> str:
    """Parses untrusted XML payload with the standard library XML parser."""
    root = ET.fromstring(request_body)
    return root.attrib.get("id", "")


def redirect_after_login_unsafe(request_args: Dict[str, str]) -> str:
    """Redirects the user to an unvalidated next URL after login."""
    next_url = request_args.get("next", "/dashboard")
    return redirect(next_url)


def redirect_after_login_safe(request_args: Dict[str, str]) -> str:
    """Redirects only after validating the destination via cross-file helper."""
    next_url = request_args.get("next", "/dashboard")
    if not is_safe_redirect_target(next_url):
        return redirect("/dashboard")
    return redirect(next_url)


def apply_refund_unsafe(user_id: str, refund_amount: float) -> float:
    """Credits a refund amount to the user's wallet without validating positive amount."""
    current = WALLET_BALANCES.get(user_id, 0.0)
    WALLET_BALANCES[user_id] = current + refund_amount
    return WALLET_BALANCES[user_id]


def hash_password_weak(password: str) -> str:
    """Hashes a user password using unsalted MD5."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def read_shared_report_safe(request_args: Dict[str, str], base_dir: str = "/var/app/reports") -> str:
    """Reads a shared report after cross-file path containment validation."""
    filename = request_args.get("file", "")
    if not filename:
        raise ValueError("Missing report filename.")
    safe_path = resolve_report_in_dir(base_dir, filename)
    with open(safe_path, "r", encoding="utf-8") as handle:
        return handle.read()
