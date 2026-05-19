from __future__ import annotations
import math
import random
from dataclasses import dataclass
from typing import List
from .matrix_ops import Vector, center_mod, squared_l2_centered


@dataclass
class DiscreteGaussianSampler:
    """Small discrete Gaussian-like sampler for the reference implementation.

    This is not a constant-time production sampler. It is intentionally simple
    and deterministic under seed for Sprint-2 mathematical validation.
    """

    sigma: float
    bound_multiplier: float = 6.0
    seed: int | None = None

    def __post_init__(self) -> None:
        if self.sigma <= 0:
            raise ValueError("sigma must be positive")
        self._rng = random.Random(self.seed)
        self._bound = max(1, int(math.ceil(self.sigma * self.bound_multiplier)))

    def sample_int(self) -> int:
        while True:
            x = int(round(self._rng.gauss(0.0, self.sigma)))
            if -self._bound <= x <= self._bound:
                return x

    def sample_vector(self, length: int) -> Vector:
        return [self.sample_int() for _ in range(length)]


def rejection_accepts(z: Vector, shift: Vector, q: int, sigma: float, rng: random.Random, M: float = 1.15) -> bool:
    """Reference rejection-sampling accept/reject predicate.

    The paper uses rejection sampling to hide the signing key distribution. Here
    we implement a simple Lyubashevsky-style density ratio check. This is for
    functional validation only, not a constant-time secure implementation.
    """
    if len(z) != len(shift):
        raise ValueError("vector length mismatch")
    z_norm = squared_l2_centered(z, q)
    z_minus_shift = [(center_mod(a, q) - center_mod(b, q)) for a, b in zip(z, shift)]
    shifted_norm = sum(x * x for x in z_minus_shift)
    # D_sigma(z) / (M * D_sigma(z-shift))
    exponent = (shifted_norm - z_norm) / (2.0 * sigma * sigma)
    prob = min(1.0, math.exp(exponent) / M)
    return rng.random() <= prob
