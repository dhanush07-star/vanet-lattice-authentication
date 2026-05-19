# VANET Lattice Batch Authentication — Project Starter

This repository is the first sprint implementation for an industry-style VANET batch authentication system based on the uploaded paper:

**Lattice-based batch authentication scheme with dynamic identity revocation in VANET**

## Important Status

This is a **research prototype starter**, not a production cryptographic implementation yet.

The current `crypto_core` implements the protocol flow and algebraic verification equations:

```text
Setup -> KeyExt -> KeyUpdate -> GenSignKey -> Sign -> Verify -> AggSign -> AggVerify
```

The production-grade lattice backend must later replace the simulated `TrapGen/SamplePre` placeholder with a correct secure implementation.

## Components

```text
crypto_core/          Paper-level cryptographic flow
cloud_pkg_service/   Cloud/PKG key management + revocation API
obu_client/          Vehicle-side signing client
rsu_forwarder/       Road Side Unit batch forwarder
fog_verifier/        Fog node aggregate verifier
experiments/         Benchmark scripts
tests/               Unit + property-based tests
docs/                Design notes
```

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q
python -m crypto_core.demo_flow
python experiments/benchmark_batch_sizes.py
```

## Run Cloud/PKG Service

```bash
uvicorn cloud_pkg_service.main:app --reload --port 8000
```

Open:

```text
http://127.0.0.1:8000/docs
```

## Run FOG Service

```bash
uvicorn fog_verifier.main:app --reload --port 8001
```

Open:

```text
http://127.0.0.1:8001/docs
```

## Sprint-1 Success Criteria

- Valid OBU signature verifies.
- Tampered message fails.
- Revoked OBU cannot create a valid signing key.
- Aggregate signature verifies for many OBUs.
- Aggregate verification fails if one message is modified.
- Basic benchmark script runs.

## Next Sprint

1. Convert service communication to MQTT/gRPC.
2. Add PostgreSQL identity/revocation persistence.
3. Add Redis KeyUpdate cache.
4. Add binary-split invalid batch isolation.
5. Add Prometheus metrics.
6. Add Docker Compose execution.
7. Begin exact SageMath validation for lattice parameters.


## Sprint 2 Additions

Sprint 2 adds a paper-faithful mathematical reference core:

```bash
PYTHONPATH=. pytest -q
PYTHONPATH=. python -m crypto_core.demo_sprint2_reference
sage sage_validation/verify_equations.sage
```

Main files:

```text
crypto_core/reference_scheme.py   # paper-style algorithms and equations
crypto_core/samplers.py           # discrete Gaussian-like sampler + rejection hook
crypto_core/kunodes.py            # KUNode-style revocation tree
sage_validation/verify_equations.sage
docs/sprint2_crypto_core.md
```

Security note: Sprint 2 validates the scheme equations and system behavior. It is not yet a constant-time production lattice trapdoor implementation.

## Sprint 3 Additions

Sprint 3 adds service-ready dynamic revocation:

```bash
PYTHONPATH=. pytest -q
PYTHONPATH=. python -m crypto_core.demo_sprint3_revocation
```

Main files:

```text
crypto_core/revocation_state.py        # revocation registry, KeyUpdate envelope/cache, Cloud manager
crypto_core/demo_sprint3_revocation.py # revocation demo flow
cloud_pkg_service/revocation_manager.py
tests/test_sprint3_revocation.py
docs/sprint3_revocation.md
```

Sprint 3 success criteria:

```text
revoked identity is excluded from new KeyUpdate
revoked OBU cannot generate signing key
old/stale epoch signature is rejected under current KeyUpdate
legal identities continue to sign and batch verify
audit events record register/revoke/restore/keyupdate actions
```

## Sprint 4 Additions

Sprint 4 converts OBU, RSU, FOG, and Cloud/PKG into deployable FastAPI services.

```bash
PYTHONPATH=. pytest -q
uvicorn cloud_pkg_service.main:app --reload --port 8000
uvicorn fog_verifier.main:app --reload --port 8001
uvicorn obu_client.main:app --reload --port 8002
uvicorn rsu_forwarder.main:app --reload --port 8003
```

Or run the whole service stack:

```bash
docker compose up --build
```

New Sprint 4 files:

```text
service_common/schemas.py              # shared API schemas
service_common/serializers.py          # JSON/dataclass conversion helpers
obu_client/main.py                     # deployable OBU signer API
rsu_forwarder/main.py                  # deployable RSU queue/forwarder API
fog_verifier/main.py                   # deployable FOG verifier API
mqtt_adapters/topics.py                # MQTT topic contract
proto/vanet_auth.proto                 # gRPC contract skeleton
docs/sprint4_services.md               # service architecture documentation
tests/test_sprint4_services.py         # service-level end-to-end tests
```

Sprint 4 success criteria:

```text
Cloud/PKG registers OBUs and issues full KeyUpdate
OBU signs messages through HTTP API
RSU queues and flushes signed messages
FOG configures public keys + KeyUpdate and verifies batches
FOG rejects revoked/stale signatures and isolates bad identities
Docker Compose includes Cloud, OBU, RSU, FOG, PostgreSQL, Redis, and MQTT broker
```
