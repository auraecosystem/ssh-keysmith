python3 cli.py generate --name server_key --type ed25519
python3 cli.py list
python3 cli.py fingerprint --file ~/.ssh/server_key.pub
python3 cli.py delete --name server_key
http://localhost:8000/?ip=192.168.1.10
