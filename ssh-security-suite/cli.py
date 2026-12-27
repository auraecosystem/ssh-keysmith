import argparse
from ssh_key_manager import SSHKeyManager

def main():
    parser = argparse.ArgumentParser(description="SSH Security Suite Key Manager")

    parser.add_argument("action", choices=["generate", "list", "fingerprint", "extract", "delete", "validate"])
    parser.add_argument("--name", help="Key name")
    parser.add_argument("--type", help="Key type (ed25519 or rsa)")
    parser.add_argument("--passphrase", default="", help="Passphrase")
    parser.add_argument("--file", help="Path to key file")

    args = parser.parse_args()
    manager = SSHKeyManager()

    if args.action == "generate":
        priv, pub = manager.generate_key(name=args.name or "id_ed25519",
                                         key_type=args.type or "ed25519",
                                         passphrase=args.passphrase)
        print("Generated:")
        print("Private:", priv)
        print("Public:", pub)

    elif args.action == "list":
        print("Available keys:")
        for k in manager.list_keys():
            print(" -", k)

    elif args.action == "fingerprint":
        print(manager.fingerprint(args.file))

    elif args.action == "extract":
        print("Public key:", manager.extract_public_key(args.file))

    elif args.action == "delete":
        manager.delete_key(args.name)
        print("Deleted:", args.name)

    elif args.action == "validate":
        print("Type:", manager.validate_key(args.file))

if __name__ == "__main__":
    main()
