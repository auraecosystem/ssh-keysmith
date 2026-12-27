from __future__ import annotations
import hmac
import os
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from .manager import SSHKeyManager
from .audit import audit_local_keys
from .errors import SSHKeysmithError, KeyAlreadyExistsError

app = FastAPI(title="SSH-Keysmith API", version="1.0.0", docs_url=None, redoc_url=None)
manager = SSHKeyManager(os.getenv("SSH_KEYSMITH_SSH_DIR"))


def require_token(authorization: str | None = Header(default=None)) -> None:
    expected = os.getenv("SSH_KEYSMITH_API_TOKEN")
    if not expected:
        raise HTTPException(status_code=503, detail="API disabled: configure SSH_KEYSMITH_API_TOKEN.")
    scheme, _, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer token.")


class GenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="id_ed25519", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    key_type: Literal["ed25519", "rsa"] = "ed25519"
    passphrase: str = Field(default="", max_length=1024)


@app.get("/health")
def health():
    return {"status": "ok", "service": "ssh-keysmith"}


@app.get("/keys", dependencies=[Depends(require_token)])
def list_keys():
    return {"keys": manager.list_keys()}


@app.post("/keys", dependencies=[Depends(require_token)])
def generate_key(payload: GenerateRequest):
    try:
        private, public = manager.generate_key(payload.name, payload.key_type, payload.passphrase)
        return {"private_key": private, "public_key": public}
    except KeyAlreadyExistsError:
        raise HTTPException(status_code=409, detail="Key already exists.")
    except SSHKeysmithError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/keys/{name}", dependencies=[Depends(require_token)])
def inspect_key(name: str):
    try:
        return manager.metadata(name)
    except SSHKeysmithError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.delete("/keys/{name}", dependencies=[Depends(require_token)])
def delete_key(name: str):
    try:
        manager.delete_key(name)
        return {"deleted": name}
    except SSHKeysmithError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/audit", dependencies=[Depends(require_token)])
def audit():
    return audit_local_keys(manager.ssh_dir)
