from __future__ import annotations

from fastapi import FastAPI, HTTPException

from crypto_core.reference_scheme import PaperReferenceCryptoCore
from service_common.schemas import OBUConfigureRequest, OBUSignRequest
from service_common.serializers import (
    identity_key_from_wire,
    key_update_from_wire,
    signature_to_wire,
)
from .obu import OBUClient

app = FastAPI(title="OBU Signer Service", version="0.4.0")
_core = PaperReferenceCryptoCore()
_obu: OBUClient | None = None


@app.get("/health")
def health():
    return {"service": "obu_client", "status": "ok", "version": "0.4.0"}


@app.post("/admin/reset")
def reset():
    global _obu
    _obu = None
    return {"message": "OBU state reset"}


@app.post("/configure")
def configure(req: OBUConfigureRequest):
    global _obu
    sk = identity_key_from_wire(req.identity_key.model_dump())
    ku = key_update_from_wire(req.key_update.model_dump())
    if req.identity != sk.identity:
        raise HTTPException(status_code=400, detail="identity does not match identity key")
    _obu = OBUClient(identity=req.identity, core=_core, sk=sk, key_update=ku)
    return {"message": "OBU configured", "state": _obu.state()}


@app.post("/key-update")
def set_key_update(req: OBUConfigureRequest):
    # Useful for demos where the full OBU configuration is resent after an epoch rotation.
    return configure(req)


@app.post("/sign")
def sign(req: OBUSignRequest):
    if _obu is None:
        raise HTTPException(status_code=409, detail="OBU is not configured")
    try:
        sig = _obu.sign_vehicle_event(req.event)
    except (PermissionError, LookupError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"signature": signature_to_wire(sig), "state": _obu.state()}


@app.get("/state")
def state():
    return {"service": "obu_client", "configured": _obu is not None, "state": _obu.state() if _obu else {}}
