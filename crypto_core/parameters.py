from dataclasses import dataclass


@dataclass(frozen=True)
class LatticeParams:
    """Parameters for the paper-faithful research implementation.

    These defaults are intentionally small so the full end-to-end system can be
    tested on a laptop. They are NOT production-security parameters.

    Paper-oriented meaning:
    - n: lattice/module dimension used by public matrix A in Z_q^(n x m)
    - m: number of columns in A / secret vector length
    - q: modulus; paper examples use q = 12289
    - small_bound: bound for secret/preimage vectors in the reference core
    - gaussian_sigma: sigma for discrete Gaussian-like signing noise y
    - challenge_mod: modulus for scalar challenge c
    - z_norm_bound: verification bound for centered infinity norm of z
    """

    n: int = 8
    m: int = 16
    q: int = 12289
    small_bound: int = 3
    gaussian_sigma: float = 3.2
    challenge_mod: int = 997
    z_norm_bound: int = 12288
    max_sign_attempts: int = 128

    @property
    def c_mod(self) -> int:
        # Backward compatibility with Sprint-1 code.
        return self.challenge_mod


DEFAULT_PARAMS = LatticeParams()


# Small test profile used in unit tests and service-flow demos.
TEST_PARAMS = DEFAULT_PARAMS


# Paper example profile from the performance table. This profile is provided
# for future benchmarking; it is too heavy for quick CI tests.
PAPER_EXAMPLE_PARAMS = LatticeParams(n=256, m=1024, q=12289, small_bound=3, gaussian_sigma=3.2)
