import copy
import pytest

from crypto_core.revocation_state import CloudPKGRevocationManager, KeyUpdateCache, RevocationRegistry


def test_keyupdate_excludes_revoked_identity_after_epoch_rotation():
    manager = CloudPKGRevocationManager()
    for identity in ["OBU_001", "OBU_002", "OBU_003"]:
        manager.register_identity(identity)

    ku1 = manager.issue_key_update(epoch=1)
    assert "OBU_002" in ku1.active_identities

    ku2 = manager.revoke_identity("OBU_002", reason="stolen credential")
    assert ku2.epoch == 2
    assert "OBU_002" not in ku2.active_identities
    assert "OBU_002" in ku2.revoked_identities

    with pytest.raises(PermissionError):
        manager.core.gen_sign_key(manager.identity_keys["OBU_002"], ku2.key_update)


def test_old_epoch_signature_is_rejected_under_latest_keyupdate():
    manager = CloudPKGRevocationManager()
    for identity in ["OBU_001", "OBU_002"]:
        manager.register_identity(identity)

    ku1 = manager.issue_key_update(epoch=1)
    sk = manager.identity_keys["OBU_001"]
    sig_epoch1 = manager.core.sign(
        manager.core.gen_sign_key(sk, ku1.key_update),
        {"identity": "OBU_001", "event": "BRAKE", "nonce": 1},
    )

    ku2 = manager.revoke_identity("OBU_002", reason="policy test")
    assert not manager.core.verify(sig_epoch1, sk, ku2.key_update)


def test_revoked_identity_can_be_restored_only_after_new_keyupdate():
    manager = CloudPKGRevocationManager()
    manager.register_identity("OBU_009")
    manager.issue_key_update(epoch=1)
    ku2 = manager.revoke_identity("OBU_009", reason="temporary investigation")
    with pytest.raises(PermissionError):
        manager.core.gen_sign_key(manager.identity_keys["OBU_009"], ku2.key_update)

    ku3 = manager.restore_identity("OBU_009", reason="false positive cleared")
    sik = manager.core.gen_sign_key(manager.identity_keys["OBU_009"], ku3.key_update)
    sig = manager.core.sign(sik, {"identity": "OBU_009", "event": "NORMAL"})
    assert manager.core.verify(sig, manager.identity_keys["OBU_009"], ku3.key_update)


def test_keyupdate_cache_returns_latest_epoch():
    manager = CloudPKGRevocationManager()
    for identity in ["OBU_001", "OBU_002", "OBU_003"]:
        manager.register_identity(identity)
    ku1 = manager.issue_key_update(epoch=1)
    ku2 = manager.revoke_identity("OBU_003", reason="malicious")

    cache = KeyUpdateCache()
    cache.put(ku1)
    cache.put(ku2)
    assert cache.latest().epoch == 2
    assert cache.get(1).key_update_hash == ku1.key_update_hash


def test_audit_events_capture_register_revoke_and_keyupdate():
    registry = RevocationRegistry(starting_epoch=1)
    manager = CloudPKGRevocationManager(registry=registry)
    manager.register_identity("OBU_001")
    manager.register_identity("OBU_002")
    manager.issue_key_update(epoch=1)
    manager.revoke_identity("OBU_002", reason="compromised OBU")

    actions = [event.action for event in registry.events]
    assert actions.count("register") == 2
    assert "revoke" in actions
    assert actions.count("issue_key_update") == 2
    summary = registry.audit_summary()
    assert summary["registered_count"] == 2
    assert summary["revoked_count"] == 1
    assert summary["active_count"] == 1


def test_batch_with_revoked_identity_fails_and_binary_isolation_finds_it():
    manager = CloudPKGRevocationManager()
    ids = [f"OBU_{i:03d}" for i in range(1, 7)]
    for identity in ids:
        manager.register_identity(identity)
    ku1 = manager.issue_key_update(epoch=1)

    signatures = []
    for identity in ids:
        sik = manager.core.gen_sign_key(manager.identity_keys[identity], ku1.key_update)
        signatures.append(manager.core.sign(sik, {"identity": identity, "event": "NORMAL", "epoch": 1}))

    ku2 = manager.revoke_identity("OBU_004", reason="post-signing revocation")
    # Simulate a replayed stale signature from revoked identity mixed with fresh legal signatures.
    fresh = []
    for identity in ids:
        if identity == "OBU_004":
            fresh.append(copy.deepcopy(signatures[3]))
        else:
            sik = manager.core.gen_sign_key(manager.identity_keys[identity], ku2.key_update)
            fresh.append(manager.core.sign(sik, {"identity": identity, "event": "NORMAL", "epoch": 2}))

    with pytest.raises(ValueError):
        manager.core.agg_sign(fresh)
    bad = manager.core.isolate_invalid_signatures(fresh, manager.identity_keys, ku2.key_update)
    assert [sig.identity for sig in bad] == ["OBU_004"]


def test_revoking_unknown_identity_raises_keyerror():
    manager = CloudPKGRevocationManager()
    with pytest.raises(KeyError):
        manager.revoke_identity("OBU_UNKNOWN", reason="not registered")
