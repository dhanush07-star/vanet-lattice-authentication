from __future__ import annotations
import hashlib
import json
from typing import Any, List


def canonical(obj: Any) -> str:
    """Stable JSON-like serialization for hashing messages and vectors."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    except TypeError:
        return str(obj)


def _digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_to_int(*parts: object, mod: int) -> int:
    h = hashlib.sha256()
    for p in parts:
        h.update(canonical(p).encode("utf-8"))
        h.update(b"|")
    return int.from_bytes(h.digest(), "big") % mod


def hash_to_small_vector(label: str, length: int, bound: int) -> List[int]:
    """Deterministically expand a label into a small vector in [-bound, bound]."""
    if bound < 0:
        raise ValueError("bound must be non-negative")
    out: List[int] = []
    counter = 0
    width = 2 * bound + 1
    while len(out) < length:
        d = _digest(f"{label}:{counter}".encode())
        for b in d:
            out.append((b % width) - bound)
            if len(out) == length:
                break
        counter += 1
    return out


def hash_identity(identity: str, A_digest: str, length: int, bound: int) -> List[int]:
    return hash_to_small_vector(f"H_id:{A_digest}:{identity}", length, bound)


def hash_time_identity(identity: str, epoch: int, A_digest: str, length: int, bound: int) -> List[int]:
    return hash_to_small_vector(f"H_id_T:{A_digest}:{identity}:{epoch}", length, bound)


def hash_message_challenge(message: object, r: object, epoch: int, c_mod: int) -> int:
    """Paper-style scalar challenge c = H(m, r, T)."""
    c = hash_to_int("challenge", message, r, epoch, mod=c_mod)
    return c if c != 0 else 1


def digest_matrix(A: object) -> str:
    return hashlib.sha256(canonical(A).encode("utf-8")).hexdigest()
