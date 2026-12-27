from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from .errors import KeyAlreadyExistsError, InvalidKeyNameError, KeyNotFoundError

KeyType = Literal["ed25519", "rsa"]


class SSHKeyManager:
    """Manage SSH keys confined to one directory.

    Private keys are stored as encrypted or unencrypted PEM/PKCS#8 files. A passphrase encrypts the
    private key at rest; an empty passphrase produces an unencrypted key.
    """

    def __init__(self, ssh_dir: str | Path | None = None):
        self.ssh_dir = Path(ssh_dir or Path.home() / ".ssh").expanduser().resolve()
        self.ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            self.ssh_dir.chmod(0o700)

    @staticmethod
    def _validate_name(name: str) -> str:
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            raise InvalidKeyNameError("Key name must be 1-64 safe characters; path separators are forbidden.")
        if name in {".", ".."}:
            raise InvalidKeyNameError("Reserved key name.")
        return name

    def _paths(self, name: str) -> tuple[Path, Path]:
        safe_name = self._validate_name(name)
        private = self.ssh_dir / safe_name
        public = self.ssh_dir / f"{safe_name}.pub"
        if private.parent != self.ssh_dir or public.parent != self.ssh_dir:
            raise InvalidKeyNameError("Key path escapes the configured key directory.")
        return private, public

    def generate_key(
        self, name: str = "id_ed25519", key_type: KeyType = "ed25519",
        passphrase: str = "", *, overwrite: bool = False,
    ) -> tuple[str, str]:
        private_path, public_path = self._paths(name)
        if private_path.exists() or public_path.exists():
            if not overwrite:
                raise KeyAlreadyExistsError(f"Key '{name}' already exists; choose another name or explicitly allow overwrite.")
            # Never silently replace a key. overwrite is an explicit destructive opt-in.
            private_path.unlink(missing_ok=True)
            public_path.unlink(missing_ok=True)

        if key_type == "ed25519":
            key = ed25519.Ed25519PrivateKey.generate()
        elif key_type == "rsa":
            key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        else:
            raise ValueError("Unsupported key type. Choose 'ed25519' or 'rsa'.")

        encryption = (
            serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
            if passphrase else serialization.NoEncryption()
        )
        private_bytes = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        public_bytes = key.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )

        # Exclusive creation prevents races from overwriting a concurrently-created key.
        fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(private_bytes)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            private_path.unlink(missing_ok=True)
            raise

        try:
            fd = os.open(public_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "wb") as stream:
                stream.write(public_bytes + b" " + name.encode("utf-8") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            private_path.unlink(missing_ok=True)
            public_path.unlink(missing_ok=True)
            raise

        return str(private_path), str(public_path)

    def list_keys(self) -> list[str]:
        return sorted(
            str(path) for path in self.ssh_dir.iterdir()
            if path.is_file() and not path.name.endswith(".pub")
            and (self.ssh_dir / f"{path.name}.pub").is_file()
        )

    def fingerprint(self, public_key: str | Path) -> str:
        path = Path(public_key).expanduser().resolve()
        if not path.is_file():
            raise KeyNotFoundError(f"Public key not found: {path}")
        raw = path.read_bytes().strip().split()
        if len(raw) < 2:
            raise ValueError("Malformed OpenSSH public key.")
        import base64
        blob = base64.b64decode(raw[1], validate=True)
        digest = hashlib.sha256(blob).digest()
        import base64 as b64
        return "SHA256:" + b64.b64encode(digest).decode().rstrip("=")

    def extract_public_key(self, private_key: str | Path, passphrase: str | None = None) -> str:
        path = Path(private_key).expanduser().resolve()
        if not path.is_file():
            raise KeyNotFoundError(f"Private key not found: {path}")
        password = passphrase.encode() if passphrase else None
        key = serialization.load_pem_private_key(path.read_bytes(), password=password)
        public_path = path.with_name(path.name + ".pub")
        data = key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        fd = os.open(public_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data + b"\n")
        return str(public_path)

    def validate_key(self, public_key: str | Path) -> str:
        path = Path(public_key).expanduser().resolve()
        if not path.is_file():
            raise KeyNotFoundError(f"Public key not found: {path}")
        fields = path.read_text(encoding="utf-8").strip().split()
        if len(fields) < 2:
            return "unknown"
        key_type = fields[0]
        if key_type == "ssh-ed25519":
            return "ed25519"
        if key_type == "ssh-rsa":
            return "rsa"
        if key_type.startswith("ecdsa-sha2-"):
            return "ecdsa"
        if key_type == "sk-ssh-ed25519@openssh.com":
            return "sk-ed25519"
        return "unknown"

    def delete_key(self, name: str) -> bool:
        private_path, public_path = self._paths(name)
        found = private_path.exists() or public_path.exists()
        if not found:
            raise KeyNotFoundError(f"Key '{name}' does not exist.")
        private_path.unlink(missing_ok=True)
        public_path.unlink(missing_ok=True)
        return True

    def metadata(self, name: str) -> dict:
        private_path, public_path = self._paths(name)
        if not public_path.is_file():
            raise KeyNotFoundError(f"Public key for '{name}' not found.")
        return {
            "name": name,
            "public_key": str(public_path),
            "private_key_present": private_path.is_file(),
            "type": self.validate_key(public_path),
            "fingerprint": self.fingerprint(public_path),
            "private_key_mode": oct(stat.S_IMODE(private_path.stat().st_mode)) if private_path.exists() else None,
        }
