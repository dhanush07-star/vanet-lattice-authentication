from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .reference_scheme import PaperReferenceCryptoCore
from .types import IdentitySecretKey, KeyUpdate


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def stable_json_hash(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class RevocationEvent:
    """Immutable audit event for dynamic identity revocation.

    The paper's revocation idea is operationally important: after an identity is
    placed into the revocation list, the next KeyUpdate must exclude that
    identity. This event gives us an auditable software record of when and why
    that happened.
    """

    event_id: str
    identity: str
    action: str  # register | revoke | restore | rotate_epoch | issue_key_update
    epoch: int
    actor: str = "system"
    reason: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class IdentityRecord:
    identity: str
    entity_type: str  # OBU | RSU | FOG | CLOUD
    status: str = "ACTIVE"  # ACTIVE | REVOKED
    registered_epoch: int = 0
    registered_at: str = field(default_factory=utc_now_iso)
    revoked_epoch: Optional[int] = None
    revoked_at: Optional[str] = None
    revocation_reason: str = ""

    @property
    def active(self) -> bool:
        return self.status == "ACTIVE"


@dataclass
class KeyUpdateEnvelope:
    """Operational wrapper around a paper KeyUpdate.

    In services we should never pass a KeyUpdate without metadata. The metadata
    is used by OBU and FOG software to reject stale epochs and to log exactly
    which revocation state was used for verification.
    """

    epoch: int
    issued_at: str
    expires_at: str
    active_identities: List[str]
    revoked_identities: List[str]
    key_update_hash: str
    key_update: KeyUpdate

    def to_safe_dict(self) -> dict:
        return {
            "epoch": self.epoch,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "active_identities": self.active_identities,
            "revoked_identities": self.revoked_identities,
            "key_update_hash": self.key_update_hash,
            "active_count": len(self.active_identities),
            "revoked_count": len(self.revoked_identities),
        }


class RevocationRegistry:
    """In-memory Sprint-3 revocation registry.

    This class is intentionally storage-neutral. In later sprints the same API
    will be backed by PostgreSQL, Redis KeyUpdate cache, and audit logs.
    """

    def __init__(self, starting_epoch: int = 1, key_update_ttl_seconds: int = 300):
        if starting_epoch < 1:
            raise ValueError("starting_epoch must be >= 1")
        self.current_epoch = starting_epoch
        self.key_update_ttl_seconds = key_update_ttl_seconds
        self.records: Dict[str, IdentityRecord] = {}
        self.events: List[RevocationEvent] = []
        self.issued_key_updates: Dict[int, KeyUpdateEnvelope] = {}

    def _append_event(self, identity: str, action: str, reason: str = "", actor: str = "system") -> RevocationEvent:
        raw = {
            "identity": identity,
            "action": action,
            "epoch": self.current_epoch,
            "actor": actor,
            "reason": reason,
            "index": len(self.events),
        }
        event = RevocationEvent(
            event_id=stable_json_hash(raw)[:16],
            identity=identity,
            action=action,
            epoch=self.current_epoch,
            actor=actor,
            reason=reason,
        )
        self.events.append(event)
        return event

    def register(self, identity: str, entity_type: str = "OBU", actor: str = "cloud_pkg") -> IdentityRecord:
        if not identity or not identity.strip():
            raise ValueError("identity must be non-empty")
        if identity in self.records:
            # Idempotent register for service reliability.
            return self.records[identity]
        record = IdentityRecord(identity=identity, entity_type=entity_type, registered_epoch=self.current_epoch)
        self.records[identity] = record
        self._append_event(identity, "register", actor=actor)
        return record

    def revoke(self, identity: str, reason: str, actor: str = "cloud_pkg") -> RevocationEvent:
        if identity not in self.records:
            raise KeyError(f"identity {identity} is not registered")
        rec = self.records[identity]
        if rec.status == "REVOKED":
            return self._append_event(identity, "revoke", reason=f"already revoked: {rec.revocation_reason}", actor=actor)
        rec.status = "REVOKED"
        rec.revoked_epoch = self.current_epoch
        rec.revoked_at = utc_now_iso()
        rec.revocation_reason = reason
        return self._append_event(identity, "revoke", reason=reason, actor=actor)

    def restore(self, identity: str, reason: str, actor: str = "cloud_pkg") -> RevocationEvent:
        if identity not in self.records:
            raise KeyError(f"identity {identity} is not registered")
        rec = self.records[identity]
        rec.status = "ACTIVE"
        rec.revoked_epoch = None
        rec.revoked_at = None
        rec.revocation_reason = ""
        return self._append_event(identity, "restore", reason=reason, actor=actor)

    def rotate_epoch(self, actor: str = "cloud_pkg") -> int:
        self.current_epoch += 1
        self._append_event("*", "rotate_epoch", actor=actor)
        return self.current_epoch

    def identities(self) -> List[str]:
        return sorted(self.records)

    def active_identities(self) -> List[str]:
        return sorted(identity for identity, rec in self.records.items() if rec.status == "ACTIVE")

    def revoked_identities(self) -> List[str]:
        return sorted(identity for identity, rec in self.records.items() if rec.status == "REVOKED")

    def is_revoked(self, identity: str) -> bool:
        rec = self.records.get(identity)
        return rec is None or rec.status == "REVOKED"

    def issue_key_update(self, core: PaperReferenceCryptoCore, epoch: Optional[int] = None) -> KeyUpdateEnvelope:
        if epoch is not None:
            if epoch < self.current_epoch:
                raise ValueError("cannot issue a KeyUpdate for an older epoch")
            self.current_epoch = epoch
        identities = self.identities()
        revoked = self.revoked_identities()
        ku = core.key_update(identities, revoked, epoch=self.current_epoch)
        issued_at_dt = datetime.now(timezone.utc).replace(microsecond=0)
        expires_at_dt = issued_at_dt + timedelta(seconds=self.key_update_ttl_seconds)
        safe_payload = {
            "epoch": ku.epoch,
            "active": sorted(ku.public_u_t),
            "revoked": sorted(ku.revoked),
            "ku_nodes": getattr(ku, "ku_nodes", []),
        }
        envelope = KeyUpdateEnvelope(
            epoch=ku.epoch,
            issued_at=issued_at_dt.isoformat(),
            expires_at=expires_at_dt.isoformat(),
            active_identities=sorted(ku.public_u_t),
            revoked_identities=sorted(ku.revoked),
            key_update_hash=stable_json_hash(safe_payload),
            key_update=ku,
        )
        self.issued_key_updates[envelope.epoch] = envelope
        self._append_event("*", "issue_key_update", reason=f"hash={envelope.key_update_hash[:16]}")
        return envelope

    def latest_key_update(self) -> KeyUpdateEnvelope | None:
        if not self.issued_key_updates:
            return None
        return self.issued_key_updates[max(self.issued_key_updates)]

    def audit_summary(self) -> dict:
        return {
            "current_epoch": self.current_epoch,
            "registered_count": len(self.records),
            "active_count": len(self.active_identities()),
            "revoked_count": len(self.revoked_identities()),
            "events_count": len(self.events),
            "latest_key_update_hash": self.latest_key_update().key_update_hash if self.latest_key_update() else None,
        }


class KeyUpdateCache:
    """Small Redis-like cache abstraction used in Sprint 3 tests.

    Later this will be replaced by Redis. Keeping the same methods now makes the
    migration easy.
    """

    def __init__(self):
        self._by_epoch: Dict[int, KeyUpdateEnvelope] = {}

    def put(self, envelope: KeyUpdateEnvelope) -> None:
        self._by_epoch[envelope.epoch] = envelope

    def get(self, epoch: int) -> KeyUpdateEnvelope | None:
        return self._by_epoch.get(epoch)

    def latest(self) -> KeyUpdateEnvelope | None:
        if not self._by_epoch:
            return None
        return self._by_epoch[max(self._by_epoch)]

    def require_latest(self) -> KeyUpdateEnvelope:
        envelope = self.latest()
        if envelope is None:
            raise LookupError("no KeyUpdate has been cached")
        return envelope


class CloudPKGRevocationManager:
    """Sprint-3 service-facing manager combining crypto core + registry."""

    def __init__(self, core: PaperReferenceCryptoCore | None = None, registry: RevocationRegistry | None = None):
        self.core = core or PaperReferenceCryptoCore()
        self.registry = registry or RevocationRegistry()
        self.identity_keys: Dict[str, IdentitySecretKey] = {}
        self.key_update_cache = KeyUpdateCache()

    def register_identity(self, identity: str, entity_type: str = "OBU") -> IdentitySecretKey:
        self.registry.register(identity, entity_type=entity_type)
        sk = self.core.key_ext(identity)
        self.identity_keys[identity] = sk
        return sk

    def revoke_identity(self, identity: str, reason: str, rotate_epoch: bool = True) -> KeyUpdateEnvelope:
        self.registry.revoke(identity, reason=reason)
        if rotate_epoch:
            self.registry.rotate_epoch()
        envelope = self.registry.issue_key_update(self.core)
        self.key_update_cache.put(envelope)
        return envelope

    def restore_identity(self, identity: str, reason: str, rotate_epoch: bool = True) -> KeyUpdateEnvelope:
        self.registry.restore(identity, reason=reason)
        if rotate_epoch:
            self.registry.rotate_epoch()
        envelope = self.registry.issue_key_update(self.core)
        self.key_update_cache.put(envelope)
        return envelope

    def issue_key_update(self, epoch: Optional[int] = None) -> KeyUpdateEnvelope:
        envelope = self.registry.issue_key_update(self.core, epoch=epoch)
        self.key_update_cache.put(envelope)
        return envelope

    def get_public_keys(self) -> Dict[str, IdentitySecretKey]:
        return dict(self.identity_keys)
