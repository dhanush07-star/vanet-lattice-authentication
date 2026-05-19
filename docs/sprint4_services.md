# Sprint 4 — Deployable Service Architecture

Sprint 4 converts the VANET batch-authentication prototype into deployable
software services. The cryptographic core remains the Sprint-2/Sprint-3 reference
implementation, but the runtime is now shaped like a real system.

## Services

| Service | Port | Role |
|---|---:|---|
| Cloud/PKG | 8000 | Trusted authority, identity registration, private-key extraction, revocation, KeyUpdate generation |
| OBU Client | 8002 | Vehicle-side signer. Stores identity key, receives KeyUpdate, signs traffic events |
| RSU Forwarder | 8003 | Roadside lightweight receiver/queue/forwarder |
| FOG Verifier | 8001 | Edge aggregator and batch verifier |
| PostgreSQL | 5432 | Future identity/revocation/audit persistence |
| Redis | 6379 | Future KeyUpdate and revocation cache |
| MQTT Broker | 1883 | Future OBU/RSU vehicle-style messaging |

## End-to-End Flow

```text
Cloud/PKG registers OBU identities
Cloud/PKG issues full KeyUpdate for current epoch
OBU service is configured with identity key + KeyUpdate
OBU signs vehicle event
RSU receives signature and queues it
RSU flushes batch
FOG is configured with public keys + KeyUpdate
FOG verifies aggregate batch
FOG isolates invalid signatures when aggregate verification fails
```

## API Summary

### Cloud/PKG

```text
POST /register
POST /key-update/full
GET  /public-keys/full
POST /revoke
GET  /revocation-state
POST /admin/reset
```

### OBU

```text
POST /configure
POST /sign
GET  /state
POST /admin/reset
```

### RSU

```text
POST /receive
GET  /batch
POST /flush
POST /forward/http
GET  /state
POST /admin/reset
```

### FOG

```text
POST /configure
POST /verify-batch
POST /ingest
GET  /state
POST /admin/reset
```

## Security Notes

Sprint 4 exposes `key_update_full.active_updates` so local OBU containers can be
configured without building secure distribution yet. In production this material
must be sent only over authenticated confidential channels and protected in
secure storage or HSM-style infrastructure.

The service layout is production-shaped, but the crypto backend is still a
reference implementation. Later sprints will add persistence, Redis caching,
monitoring, stress testing, simulation, and optimized crypto.

## Docker Run

```bash
docker compose up --build
```

Open docs:

```text
http://127.0.0.1:8000/docs  Cloud/PKG
http://127.0.0.1:8001/docs  FOG
http://127.0.0.1:8002/docs  OBU
http://127.0.0.1:8003/docs  RSU
```
