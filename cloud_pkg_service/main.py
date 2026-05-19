from __future__ import annotations

from dataclasses import asdict
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional

from service_common.serializers import (
    identity_key_to_wire,
    key_update_to_wire,
    public_keys_to_wire,
)
from . import revocation_manager

app = FastAPI(
    title="Cloud/PKG Service",
    version="0.4.0",
    description="Trusted PKG service for identity registration, private-key extraction, revocation, and KeyUpdate issue.",
)


class RegisterRequest(BaseModel):
    identity: str
    entity_type: str = "OBU"


class RevokeRequest(BaseModel):
    identity: str
    reason: str = "manual revocation"
    rotate_epoch: bool = True


class RestoreRequest(BaseModel):
    identity: str
    reason: str = "manual restore"
    rotate_epoch: bool = True


class KeyUpdateRequest(BaseModel):
    epoch: Optional[int] = None


def mgr():
    return revocation_manager.manager


@app.get("/health")
def health():
    return {"service": "cloud_pkg", "status": "ok", "version": "0.4.0"}


@app.post("/admin/reset")
def admin_reset():
    revocation_manager.reset_manager()
    return {"message": "cloud/pkg state reset", "version": "0.4.0"}


@app.post("/register")
def register(req: RegisterRequest):
    sk = mgr().register_identity(req.identity, entity_type=req.entity_type)
    return {
        "message": "registered",
        "identity_key": identity_key_to_wire(sk),
        "registry": mgr().registry.audit_summary(),
    }


@app.post("/revoke")
def revoke(req: RevokeRequest):
    try:
        envelope = mgr().revoke_identity(req.identity, reason=req.reason, rotate_epoch=req.rotate_epoch)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "message": "revoked",
        "key_update": envelope.to_safe_dict(),
        "key_update_full": key_update_to_wire(envelope.key_update),
        "registry": mgr().registry.audit_summary(),
    }


@app.post("/restore")
def restore(req: RestoreRequest):
    try:
        envelope = mgr().restore_identity(req.identity, reason=req.reason, rotate_epoch=req.rotate_epoch)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "message": "restored",
        "key_update": envelope.to_safe_dict(),
        "key_update_full": key_update_to_wire(envelope.key_update),
        "registry": mgr().registry.audit_summary(),
    }


@app.post("/key-update")
def key_update(req: KeyUpdateRequest):
    try:
        envelope = mgr().issue_key_update(epoch=req.epoch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": "key update generated", "key_update": envelope.to_safe_dict()}


@app.post("/key-update/full")
def key_update_full(req: KeyUpdateRequest):
    """Return full KeyUpdate material for local prototype services.

    Production note: active_updates are signing-key update components and must be
    distributed only through authenticated confidential channels.
    """
    try:
        envelope = mgr().issue_key_update(epoch=req.epoch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "message": "full key update generated",
        "key_update": envelope.to_safe_dict(),
        "key_update_full": key_update_to_wire(envelope.key_update),
    }


@app.get("/key-update/latest")
def latest_key_update():
    envelope = mgr().key_update_cache.latest()
    if envelope is None:
        raise HTTPException(status_code=404, detail="no KeyUpdate generated yet")
    return envelope.to_safe_dict()


@app.get("/key-update/latest/full")
def latest_key_update_full():
    envelope = mgr().key_update_cache.latest()
    if envelope is None:
        raise HTTPException(status_code=404, detail="no KeyUpdate generated yet")
    return {
        "key_update": envelope.to_safe_dict(),
        "key_update_full": key_update_to_wire(envelope.key_update),
    }


@app.get("/public-keys")
def public_keys():
    return {identity: asdict(sk) for identity, sk in mgr().get_public_keys().items()}


@app.get("/public-keys/full")
def public_keys_full():
    return public_keys_to_wire(mgr().get_public_keys())


@app.get("/system/public")
def system_public():
    return {
        "public_params": asdict(mgr().core.pp),
        "master_public_key": asdict(mgr().core.mpk),
        "warning": "reference implementation parameters, not production security parameters",
    }


@app.get("/revocation-state")
def revocation_state():
    return {
        "registry": mgr().registry.audit_summary(),
        "identities": {identity: asdict(record) for identity, record in mgr().registry.records.items()},
        "events": [event.to_dict() for event in mgr().registry.events],
    }
