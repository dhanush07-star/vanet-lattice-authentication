from __future__ import annotations
from typing import Iterable, List
import math

Vector = List[int]
Matrix = List[List[int]]


def mod_q(x: int, q: int) -> int:
    return int(x) % q


def center_mod(x: int, q: int) -> int:
    y = int(x) % q
    if y > q // 2:
        y -= q
    return y


def vec_center(v: Iterable[int], q: int) -> Vector:
    return [center_mod(x, q) for x in v]


def vec_mod(v: Iterable[int], q: int) -> Vector:
    return [int(x) % q for x in v]


def vec_add(a: Vector, b: Vector, q: int) -> Vector:
    if len(a) != len(b):
        raise ValueError(f"vector length mismatch: {len(a)} != {len(b)}")
    return [(x + y) % q for x, y in zip(a, b)]


def vec_sub(a: Vector, b: Vector, q: int) -> Vector:
    if len(a) != len(b):
        raise ValueError(f"vector length mismatch: {len(a)} != {len(b)}")
    return [(x - y) % q for x, y in zip(a, b)]


def vec_scalar_mul(v: Vector, c: int, q: int) -> Vector:
    return [(x * c) % q for x in v]


def vec_sum(vectors: Iterable[Vector], q: int, length: int | None = None) -> Vector:
    vectors = list(vectors)
    if not vectors:
        if length is None:
            return []
        return [0] * length
    out = [0] * len(vectors[0])
    for v in vectors:
        if len(v) != len(out):
            raise ValueError(f"vector length mismatch: {len(v)} != {len(out)}")
        out = vec_add(out, v, q)
    return out


def mat_vec_mul(A: Matrix, x: Vector, q: int) -> Vector:
    if not A:
        return []
    if len(A[0]) != len(x):
        raise ValueError(f"matrix/vector mismatch: {len(A[0])} != {len(x)}")
    return [sum(aij * xj for aij, xj in zip(row, x)) % q for row in A]


def max_abs_centered(v: Vector, q: int) -> int:
    """Max absolute entry after centering entries modulo q around 0."""
    return max((abs(center_mod(x, q)) for x in v), default=0)


def squared_l2_centered(v: Vector, q: int) -> int:
    return sum(center_mod(x, q) ** 2 for x in v)


def infinity_norm(v: Vector) -> int:
    return max((abs(int(x)) for x in v), default=0)


def l2_norm(v: Vector) -> float:
    return math.sqrt(sum(int(x) * int(x) for x in v))
