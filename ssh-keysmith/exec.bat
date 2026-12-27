export SSH_KEYSMITH_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SSH_KEYSMITH_SSH_DIR="$HOME/.ssh"
uvicorn ssh_keysmith.main:app --host 127.0.0.1 --port 8000
curl -H "Authorization: Bearer $SSH_KEYSMITH_API_TOKEN" \\
  http://127.0.0.1:8000/keys
