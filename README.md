# SSH-Keysmith

A local-first SSH key lifecycle manager with a Python API, CLI, and read-only local security audit.

## Features

- Generate Ed25519 and RSA-4096 key pairs.
- Store private keys with restrictive POSIX permissions (`0600`) and SSH directory permissions (`0700`).
- Encrypt private keys at rest when a passphrase is supplied.
- Refuse accidental overwrites; validate key names and confine generated paths to the configured key directory.
- List, inspect, fingerprint, extract public keys, validate key types, and delete key pairs.
- Optional FastAPI interface protected by a bearer token.
- Local SSH permissions/configuration audit; no remote host scanning.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[api,dev]"
```

`ssh-keygen` is not required for key generation. The `cryptography` package performs key generation and private-key serialization; public keys are emitted in OpenSSH format.

## CLI

```bash
ssh-keysmith generate --name workstation --type ed25519 --passphrase
ssh-keysmith list
ssh-keysmith inspect --name workstation
ssh-keysmith fingerprint --file ~/.ssh/workstation.pub
ssh-keysmith validate --file ~/.ssh/workstation.pub
ssh-keysmith audit
ssh-keysmith delete --name workstation
```

The `--passphrase` option prompts interactively; it does not put the secret in shell history or process arguments. Deletion requires typing `DELETE`.

## API

Set a long, random token through the deployment environment:

```bash
export SSH_KEYSMITH_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SSH_KEYSMITH_SSH_DIR="$HOME/.ssh"
uvicorn ssh_keysmith.main:app --host 127.0.0.1 --port 8000
```

The `/health` endpoint is public. All key-management and audit endpoints require:

```http
Authorization: Bearer YOUR_TOKEN
```

Example:

```bash
curl -H "Authorization: Bearer $SSH_KEYSMITH_API_TOKEN" \\
  http://127.0.0.1:8000/keys
```

The API intentionally does not return private-key material. Put it behind TLS, firewall it to trusted clients, and use a dedicated unprivileged service account. Do not expose it directly to the public internet.

## Tests

```bash
pytest
ruff check .
```

## Deployment

- Nginx: `deploy/nginx/ssh-keysmith.conf` is a server fragment intended to be included inside the `http {}` context.
- Supervisor: `deploy/supervisor/ssh-keysmith.conf` runs the ASGI application on loopback TCP port 8000.
- Keep the Nginx upstream and Uvicorn listener aligned; this project uses loopback TCP, not a Unix socket.

## Scope and limitations

This release manages local key files and performs local configuration checks. It does not connect to remote SSH servers, revoke keys from remote accounts, rotate deployed credentials, or manage cloud/third-party secrets. Those actions require explicit integration and authorization.

## License

MIT. See `LICENSE`.
