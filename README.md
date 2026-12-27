# ssh-keysmith


> Copy
# SSH Security Suite

A complete toolkit for managing SSH keys programmatically.

## Features
- Generate Ed25519 and RSA keys
- Extract public keys
- Fingerprint keys
- Validate key types
- Delete keys safely
- CLI interface
- Modular Python API

## Install
```bash
pip install -r requirements.txt
Code
```
> Copy

## Usage
```bash
python3 cli.py generate --name mykey --type ed25519
python3 cli.py list
python3 cli.py fingerprint --file ~/.ssh/mykey.pub
```
> Copy

📌 requirements.txt


> Copy
(No external dependencies required.)
