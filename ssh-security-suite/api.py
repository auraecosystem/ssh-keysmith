from fastapi import FastAPI
from ssh_key_manager import SSHKeyManager
from ssh_audit_module import run_audit

app = FastAPI(title="SSH Security Suite API")

manager = SSHKeyManager()

@app.get("/keys")
def list_keys():
    return {"keys": manager.list_keys()}

@app.post("/keys/generate")
def generate_key(name: str = "id_ed25519", key_type: str = "ed25519", passphrase: str = ""):
    priv, pub = manager.generate_key(name=name, key_type=key_type, passphrase=passphrase)
    return {"private_key": priv, "public_key": pub}

@app.get("/keys/fingerprint")
def fingerprint(file: str):
    return {"fingerprint": manager.fingerprint(file)}

@app.get("/audit")
def audit(ip: str, port: int = 22):
    return run_audit(ip, port)
