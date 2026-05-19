from __future__ import annotations

from fastapi import FastAPI, HTTPException

from crypto_core.reference_scheme import PaperReferenceCryptoCore
from service_common.schemas import FogConfigureRequest, FogVerifyRequest
from service_common.serializers import (
    aggregate_to_wire,
    key_update_from_wire,
    public_keys_from_wire,
    signatures_from_wire,
    signatures_to_wire,
)
from .verifier import FOGVerifier

app = FastAPI(title="FOG Verifier Service", version="0.4.0")
_core = PaperReferenceCryptoCore()
_verifier = FOGVerifier(_core)


@app.get("/health")
def health():
    return {"service": "fog_verifier", "status": "ok", "version": "0.4.0"}


@app.post("/admin/reset")
def reset():
    global _verifier
    _verifier = FOGVerifier(_core)
    return {"message": "FOG verifier state reset", "state": _verifier.state()}


@app.post("/configure")
def configure(req: FogConfigureRequest):
    public_keys = public_keys_from_wire({identity: item.model_dump() for identity, item in req.public_keys.items()})
    ku = key_update_from_wire(req.key_update.model_dump())
    _verifier.configure(public_keys, ku)
    return {"message": "FOG configured", "state": _verifier.state()}


@app.post("/verify-batch")
def verify_batch(req: FogVerifyRequest):
    if not _verifier.configured():
        raise HTTPException(status_code=409, detail="FOG is not configured")
    signatures = signatures_from_wire([item.model_dump() for item in req.signatures])
    try:
        accepted, agg, bad = _verifier.verify_batch(signatures)
    except LookupError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "accepted": accepted,
        "batch_size": len(signatures),
        "bad_count": len(bad),
        "bad_identities": [sig.identity for sig in bad],
        "aggregate_signature": aggregate_to_wire(agg) if agg is not None else None,
        "bad_signatures": signatures_to_wire(bad) if req.isolate_invalid else [],
        "state": _verifier.state(),
    }


@app.post("/ingest")
def ingest(req: FogVerifyRequest):
    # Alias used by RSU forwarding and future MQTT/gRPC adapters.
    return verify_batch(req)


@app.get("/state")
def state():
    return {"service": "fog_verifier", **_verifier.state()}
