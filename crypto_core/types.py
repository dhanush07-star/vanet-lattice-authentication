from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Dict, List, Any
from .matrix_ops import Matrix, Vector

@dataclass
class PublicParams:
    n: int
    m: int
    q: int
    c_mod: int

@dataclass
class MasterPublicKey:
    A: Matrix

@dataclass
class MasterSecretKey:
    # Prototype placeholder for trapdoor/master secret.
    # Exact TrapGen/SamplePre implementation will replace this in the secure core.
    seed: str

@dataclass
class IdentitySecretKey:
    identity: str
    e_id: Vector
    u_id: Vector

@dataclass
class KeyUpdate:
    epoch: int
    active_updates: Dict[str, Vector]
    public_u_t: Dict[str, Vector]
    revoked: List[str]

@dataclass
class SigningKey:
    identity: str
    epoch: int
    vector: Vector
    u_combined: Vector

@dataclass
class Signature:
    identity: str
    epoch: int
    message: Any
    z: Vector
    r: Vector
    c: int

@dataclass
class AggregateSignature:
    epoch: int
    signatures_count: int
    identities: List[str]
    messages: List[Any]
    Z: Vector
    R: List[Vector]
    C: List[int]


def to_dict(obj):
    return asdict(obj)
