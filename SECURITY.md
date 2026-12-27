# Security Policy

SSH-Keysmith is a local key-management utility. Treat private keys and passphrases as secrets.

- Never upload private keys, passphrases, API tokens, or `.env` files to source control.
- Use encrypted private keys where operationally practical.
- Keep the key directory at `0700` and private keys at `0600` on POSIX systems.
- The optional API is disabled until `SSH_KEYSMITH_API_TOKEN` is configured.
- Place the API behind TLS and a trusted reverse proxy; restrict network access.
- The API does not expose private-key contents or accept arbitrary filesystem paths.
- Audit operations are local and read-only; they do not scan remote hosts.
- Report security issues privately to the project maintainer.
