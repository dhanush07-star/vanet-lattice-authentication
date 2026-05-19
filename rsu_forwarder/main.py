from __future__ import annotations

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from service_common.schemas import RSUReceiveRequest, RSUForwardRequest
from service_common.serializers import signature_from_wire, signatures_to_wire
from .forwarder import RSUForwarder

app = FastAPI(title="RSU Forwarder Service", version="0.4.0")
_forwarder = RSUForwarder()


class ConfigureRequest(BaseModel):
    max_batch_size: int = 256


@app.get("/health")
def health():
    return {"service": "rsu_forwarder", "status": "ok", "version": "0.4.0"}


@app.post("/configure")
def configure(req: ConfigureRequest):
    global _forwarder
    if req.max_batch_size < 1:
        raise HTTPException(status_code=400, detail="max_batch_size must be positive")
    _forwarder = RSUForwarder(max_batch_size=req.max_batch_size)
    return {"message": "RSU configured", "state": _forwarder.state()}


@app.post("/admin/reset")
def reset():
    _forwarder.reset()
    return {"message": "RSU queue reset", "state": _forwarder.state()}


@app.post("/receive")
def receive(req: RSUReceiveRequest):
    try:
        _forwarder.receive_from_obu(signature_from_wire(req.signature.model_dump()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": "signature queued", "state": _forwarder.state()}


@app.get("/batch")
def batch():
    return {"signatures": signatures_to_wire(_forwarder.peek_batch()), "state": _forwarder.state()}


@app.post("/flush")
def flush():
    signatures = _forwarder.flush_batch()
    return {"signatures": signatures_to_wire(signatures), "state": _forwarder.state()}


@app.post("/forward/http")
def forward_http(req: RSUForwardRequest):
    signatures = _forwarder.peek_batch()
    payload = {"signatures": signatures_to_wire(signatures), "isolate_invalid": True}
    try:
        response = httpx.post(req.fog_verify_url, json=payload, timeout=5.0)
        response.raise_for_status()
    except Exception as exc:  # pragma: no cover - depends on external service
        raise HTTPException(status_code=502, detail=f"FOG forwarding failed: {exc}") from exc
    if req.flush_after_forward:
        _forwarder.flush_batch()
    return {"fog_response": response.json(), "state": _forwarder.state()}


@app.get("/state")
def state():
    return {"service": "rsu_forwarder", **_forwarder.state()}
