from __future__ import annotations
from pathlib import Path
import os
import stat


def audit_local_keys(ssh_dir: str | Path | None = None) -> dict:
    """Perform a local, read-only permissions/configuration review; no network scan."""
    root = Path(ssh_dir or Path.home() / ".ssh").expanduser()
    findings: list[dict] = []
    if not root.exists():
        return {"directory": str(root), "findings": [{"severity": "warning", "check": "directory", "detail": "SSH directory does not exist."}]}
    if os.name == "posix":
        mode = stat.S_IMODE(root.stat().st_mode)
        if mode & 0o077:
            findings.append({"severity": "high", "check": "directory_permissions", "detail": f"{root} permissions are {oct(mode)}; recommend 0700."})
    for item in root.iterdir():
        if not item.is_file() or item.name.endswith(".pub"):
            continue
        if os.name == "posix":
            mode = stat.S_IMODE(item.stat().st_mode)
            if mode & 0o077:
                findings.append({"severity": "high", "check": "private_key_permissions", "detail": f"{item.name} permissions are {oct(mode)}; recommend 0600."})
    config = root / "config"
    if config.is_file():
        for number, line in enumerate(config.read_text(errors="replace").splitlines(), 1):
            stripped = line.strip().lower()
            if stripped.startswith("strict host key checking") and stripped.split()[-1] in {"no", "off"}:
                findings.append({"severity": "medium", "check": "host_key_checking", "detail": f"SSH config line {number} disables strict host-key checking."})
    return {"directory": str(root), "findings": findings, "checks": ["directory_permissions", "private_key_permissions", "strict_host_key_checking"]}
