from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict, Iterable, List

from crypto_core.types import AggregateSignature, IdentitySecretKey, KeyUpdate, Signature


JsonDict = Dict[str, Any]


def identity_key_to_wire(sk: IdentitySecretKey) -> JsonDict:
    return asdict(sk)


def identity_key_from_wire(data: JsonDict) -> IdentitySecretKey:
    return IdentitySecretKey(identity=str(data["identity"]), e_id=list(data["e_id"]), u_id=list(data["u_id"]))


def public_keys_to_wire(public_keys: Dict[str, IdentitySecretKey]) -> Dict[str, JsonDict]:
    return {identity: identity_key_to_wire(sk) for identity, sk in public_keys.items()}


def public_keys_from_wire(data: Dict[str, JsonDict]) -> Dict[str, IdentitySecretKey]:
    return {identity: identity_key_from_wire(sk_data) for identity, sk_data in data.items()}


def key_update_to_wire(ku: KeyUpdate) -> JsonDict:
    payload = asdict(ku)
    payload["ku_nodes"] = getattr(ku, "ku_nodes", [])
    payload["ku_covered"] = getattr(ku, "ku_covered", {})
    return payload


def key_update_from_wire(data: JsonDict) -> KeyUpdate:
    ku = KeyUpdate(
        epoch=int(data["epoch"]),
        active_updates={identity: list(vec) for identity, vec in data.get("active_updates", {}).items()},
        public_u_t={identity: list(vec) for identity, vec in data.get("public_u_t", {}).items()},
        revoked=list(data.get("revoked", [])),
    )
    if "ku_nodes" in data:
        ku.ku_nodes = data["ku_nodes"]  # type: ignore[attr-defined]
    if "ku_covered" in data:
        ku.ku_covered = data["ku_covered"]  # type: ignore[attr-defined]
    return ku


def signature_to_wire(sig: Signature) -> JsonDict:
    return asdict(sig)


def signature_from_wire(data: JsonDict) -> Signature:
    return Signature(
        identity=str(data["identity"]),
        epoch=int(data["epoch"]),
        message=data["message"],
        z=list(data["z"]),
        r=list(data["r"]),
        c=int(data["c"]),
    )


def signatures_to_wire(signatures: Iterable[Signature]) -> List[JsonDict]:
    return [signature_to_wire(sig) for sig in signatures]


def signatures_from_wire(items: Iterable[JsonDict]) -> List[Signature]:
    return [signature_from_wire(item) for item in items]


def aggregate_to_wire(agg: AggregateSignature) -> JsonDict:
    return asdict(agg)


def aggregate_from_wire(data: JsonDict) -> AggregateSignature:
    return AggregateSignature(
        epoch=int(data["epoch"]),
        signatures_count=int(data["signatures_count"]),
        identities=list(data["identities"]),
        messages=list(data["messages"]),
        Z=list(data["Z"]),
        R=[list(vec) for vec in data["R"]],
        C=[int(c) for c in data["C"]],
    )


def redact_key_update_for_logs(ku: KeyUpdate) -> JsonDict:
    return {
        "epoch": ku.epoch,
        "active_identities": sorted(ku.public_u_t),
        "revoked": sorted(ku.revoked),
        "active_count": len(ku.public_u_t),
        "ku_nodes": getattr(ku, "ku_nodes", []),
    }
