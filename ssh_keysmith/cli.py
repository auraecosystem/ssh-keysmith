from __future__ import annotations
import argparse
import getpass
import json
from pathlib import Path

from .manager import SSHKeyManager
from .audit import audit_local_keys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ssh-keysmith", description="Secure local SSH key lifecycle manager")
    parser.add_argument("--ssh-dir", type=Path, help="Key directory (default: ~/.ssh)")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="Generate a key pair")
    gen.add_argument("--name", default="id_ed25519")
    gen.add_argument("--type", choices=["ed25519", "rsa"], default="ed25519")
    gen.add_argument("--passphrase", action="store_true", help="Prompt securely for a passphrase")
    sub.add_parser("list", help="List managed key pairs")
    fp = sub.add_parser("fingerprint", help="Fingerprint a public key")
    fp.add_argument("--file", required=True, type=Path)
    ex = sub.add_parser("extract", help="Derive a public key from a private key")
    ex.add_argument("--file", required=True, type=Path)
    ex.add_argument("--passphrase", action="store_true")
    delete = sub.add_parser("delete", help="Delete a key pair")
    delete.add_argument("--name", required=True)
    validate = sub.add_parser("validate", help="Identify a public key type")
    validate.add_argument("--file", required=True, type=Path)
    sub.add_parser("audit", help="Audit local SSH key permissions and SSH config")
    meta = sub.add_parser("inspect", help="Show public metadata for a key")
    meta.add_argument("--name", required=True)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    manager = SSHKeyManager(args.ssh_dir)
    if args.command == "generate":
        phrase = getpass.getpass("Passphrase (leave blank for none): ") if args.passphrase else ""
        if args.passphrase:
            confirm = getpass.getpass("Confirm passphrase: ")
            if phrase != confirm:
                raise SystemExit("Passphrases do not match.")
        private, public = manager.generate_key(args.name, args.type, phrase)
        print(json.dumps({"private_key": private, "public_key": public}, indent=2))
    elif args.command == "list":
        print("\n".join(manager.list_keys()))
    elif args.command == "fingerprint":
        print(manager.fingerprint(args.file))
    elif args.command == "extract":
        phrase = getpass.getpass("Private-key passphrase: ") if args.passphrase else None
        print(manager.extract_public_key(args.file, phrase))
    elif args.command == "delete":
        confirm = input(f"Delete key pair '{args.name}'? Type DELETE to confirm: ")
        if confirm != "DELETE":
            raise SystemExit("Cancelled.")
        manager.delete_key(args.name)
        print("Deleted.")
    elif args.command == "validate":
        print(manager.validate_key(args.file))
    elif args.command == "audit":
        print(json.dumps(audit_local_keys(manager.ssh_dir), indent=2))
    elif args.command == "inspect":
        print(json.dumps(manager.metadata(args.name), indent=2))


if __name__ == "__main__":
    main()
