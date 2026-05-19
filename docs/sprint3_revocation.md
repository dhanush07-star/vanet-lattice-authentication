# Sprint 3 — Dynamic Identity Revocation

## Goal

Sprint 3 converts revocation from a simple list into a service-ready subsystem.
The purpose is to make the paper's dynamic identity revocation behavior explicit:

1. Cloud/PKG registers identities.
2. Cloud/PKG maintains an auditable revocation registry.
3. Every KeyUpdate is bound to an epoch.
4. A revoked identity is excluded from the next KeyUpdate.
5. OBU cannot generate a valid signing key without its KeyUpdate component.
6. FOG rejects stale signatures and signatures from revoked identities.

## New Files

```text
crypto_core/revocation_state.py
crypto_core/demo_sprint3_revocation.py
cloud_pkg_service/revocation_manager.py
tests/test_sprint3_revocation.py
docs/sprint3_revocation.md
```

## Main Classes

### RevocationRegistry

In-memory registry for Sprint 3. Later it will move to PostgreSQL.

Responsibilities:

```text
register identity
revoke identity
restore identity
rotate epoch
issue KeyUpdate
maintain audit events
track active/revoked identity counts
```

### KeyUpdateEnvelope

A service-level wrapper around the cryptographic KeyUpdate.

It contains:

```text
epoch
issued_at
expires_at
active_identities
revoked_identities
key_update_hash
raw KeyUpdate object
```

### KeyUpdateCache

Redis-like abstraction used now for tests. In later sprints it will be backed by Redis.

### CloudPKGRevocationManager

Combines:

```text
PaperReferenceCryptoCore
RevocationRegistry
IdentitySecretKeys
KeyUpdateCache
```

## Revocation Flow

```mermaid
sequenceDiagram
    participant Admin
    participant Cloud as Cloud/PKG
    participant Reg as Revocation Registry
    participant KU as KeyUpdate Cache
    participant OBU as OBU
    participant FOG as FOG Verifier

    Admin->>Cloud: Revoke OBU_003
    Cloud->>Reg: Mark OBU_003 as REVOKED
    Cloud->>Reg: Rotate epoch
    Cloud->>Reg: Generate new KeyUpdate
    Cloud->>KU: Cache KeyUpdate envelope
    KU--xOBU: No valid update component for OBU_003
    OBU->>OBU: GenSignKey fails
    FOG->>FOG: Reject stale/revoked signature
```

## Sprint 3 Tests

```text
1. KeyUpdate excludes revoked identity after epoch rotation.
2. Revoked identity cannot generate signing key.
3. Old epoch signature is rejected under latest KeyUpdate.
4. Restored identity only works after a new KeyUpdate.
5. KeyUpdate cache returns the latest epoch.
6. Audit events capture register, revoke, restore, and issue_key_update.
7. Batch with a stale revoked identity fails aggregate verification.
8. Binary invalid isolation finds the revoked/stale identity.
9. Unknown identity revocation raises an error.
```

## Commands

```bash
PYTHONPATH=. pytest -q
PYTHONPATH=. python -m crypto_core.demo_sprint3_revocation
```

## Industry Mapping

| Sprint 3 object | Later production technology |
|---|---|
| RevocationRegistry | PostgreSQL |
| KeyUpdateCache | Redis |
| RevocationEvent | Append-only audit table / SIEM logs |
| KeyUpdateEnvelope | Signed service payload |
| CloudPKGRevocationManager | Cloud/PKG microservice |
