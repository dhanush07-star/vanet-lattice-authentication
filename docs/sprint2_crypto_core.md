# Sprint 2: Paper-Faithful Crypto Core and SageMath Validation

## Goal

Sprint 2 upgrades the project from a service-flow prototype to a paper-faithful mathematical reference implementation.

The implementation now follows this algorithm flow:

```text
Setup -> KeyExt -> KeyUpdate -> GenSignKey -> Sign -> Verify -> AggSign -> AggVerify
```

## What changed

1. Added `PaperReferenceCryptoCore` in `crypto_core/reference_scheme.py`.
2. Added paper-style verification: `r_hat = A z - (u_id + u_T)c`.
3. Added aggregate verification equation validation: `A Z = sum(r_i + (u_i + u_{i,T})c_i)`.
4. Added discrete Gaussian-like sampler and rejection sampling hook.
5. Added KUNode-style binary revocation tree for dynamic revocation experiments.
6. Added invalid-batch isolation by binary splitting.
7. Added SageMath validation script.

## Important security boundary

This Sprint-2 implementation is still a **reference implementation**, not production cryptography.

TrapGen/SamplePre are represented by deterministic preimage generation so the exact algebraic equations can be tested. The production track must later replace this part with a reviewed lattice trapdoor implementation or use standardized post-quantum signature schemes for deployment comparison.

## Run

```bash
PYTHONPATH=. pytest -q
PYTHONPATH=. python -m crypto_core.demo_sprint2_reference
sage sage_validation/verify_equations.sage
```

## Sprint-2 acceptance criteria

- Valid single signature verifies.
- Modified message fails.
- Modified `r` fails.
- Aggregate signature verifies.
- Aggregate equation is validated directly.
- Revoked identity cannot generate signing key.
- KUNode covers legal users and excludes revoked users.
- Invalid message can be isolated from a failed batch.
