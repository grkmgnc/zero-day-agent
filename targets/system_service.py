import subprocess


def ping_host_unsafe(request_args: dict[str, str]) -> str:
    """Runs a diagnostic ping against a user-supplied hostname."""
    host = request_args.get("host", "127.0.0.1")
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout


def ping_host_safe(host: str) -> str:
    """Runs a diagnostic ping without invoking a shell."""
    if not host or any(ch in host for ch in (";", "&", "|", "$", "`")):
        raise ValueError("Invalid hostname")
    result = subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    return result.stdout
