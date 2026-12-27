import subprocess
from pathlib import Path

class SSHKeyManager:
    def __init__(self, ssh_dir=None):
        self.ssh_dir = Path(ssh_dir or Path.home() / ".ssh")
        self.ssh_dir.mkdir(parents=True, exist_ok=True)

    def generate_key(self, name="id_ed25519", key_type="ed25519", passphrase=""):
        key_path = self.ssh_dir / name

        if key_type == "ed25519":
            cmd = ["ssh-keygen", "-t", "ed25519", "-f", str(key_path), "-N", passphrase]
        elif key_type == "rsa":
            cmd = ["ssh-keygen", "-t", "rsa", "-b", "4096", "-f", str(key_path), "-N", passphrase]
        else:
            raise ValueError("Unsupported key type. Use 'ed25519' or 'rsa'.")

        subprocess.run(cmd, check=True)
        return str(key_path), str(key_path) + ".pub"

    def extract_public_key(self, private_key):
        private_key = Path(private_key)
        public_key = private_key.with_suffix(".pub")

        cmd = ["ssh-keygen", "-y", "-f", str(private_key)]
        pub = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

        public_key.write_text(pub)
        return str(public_key)

    def fingerprint(self, public_key):
        cmd = ["ssh-keygen", "-l", "-f", public_key]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def list_keys(self):
        keys = []
        for file in self.ssh_dir.iterdir():
            if file.suffix == "" and file.with_suffix(".pub").exists():
                keys.append(str(file))
        return keys

    def delete_key(self, key_name):
        private_key = self.ssh_dir / key_name
        public_key = private_key.with_suffix(".pub")

        if private_key.exists():
            private_key.unlink()
        if public_key.exists():
            public_key.unlink()

        return True

    def validate_key(self, public_key):
        content = Path(public_key).read_text().strip()
        if content.startswith("ssh-ed25519"):
            return "ed25519"
        if content.startswith("ssh-rsa"):
            return "rsa"
        return "unknown"
