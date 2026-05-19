from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class IdentityKeyPayload(BaseModel):
    identity: str
    e_id: List[int]
    u_id: List[int]


class KeyUpdatePayload(BaseModel):
    epoch: int
    active_updates: Dict[str, List[int]] = Field(default_factory=dict)
    public_u_t: Dict[str, List[int]] = Field(default_factory=dict)
    revoked: List[str] = Field(default_factory=list)
    ku_nodes: List[int] = Field(default_factory=list)
    ku_covered: Dict[str, bool] = Field(default_factory=dict)


class SignaturePayload(BaseModel):
    identity: str
    epoch: int
    message: Any
    z: List[int]
    r: List[int]
    c: int


class OBUConfigureRequest(BaseModel):
    identity: str
    identity_key: IdentityKeyPayload
    key_update: KeyUpdatePayload


class OBUSignRequest(BaseModel):
    event: Dict[str, Any]


class RSUReceiveRequest(BaseModel):
    signature: SignaturePayload


class RSUForwardRequest(BaseModel):
    fog_verify_url: str
    flush_after_forward: bool = True


class FogConfigureRequest(BaseModel):
    public_keys: Dict[str, IdentityKeyPayload]
    key_update: KeyUpdatePayload


class FogVerifyRequest(BaseModel):
    signatures: List[SignaturePayload]
    isolate_invalid: bool = True


class ServiceStateResponse(BaseModel):
    service: str
    configured: bool
    details: Dict[str, Any] = Field(default_factory=dict)
