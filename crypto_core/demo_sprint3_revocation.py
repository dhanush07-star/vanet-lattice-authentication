from __future__ import annotations

from .revocation_state import CloudPKGRevocationManager


def main() -> None:
    manager = CloudPKGRevocationManager()
    ids = [f"OBU_{i:03d}" for i in range(1, 6)]
    for identity in ids:
        manager.register_identity(identity)

    ku1 = manager.issue_key_update(epoch=1)
    print("epoch 1:", ku1.to_safe_dict())

    core = manager.core
    pks = manager.get_public_keys()
    signatures = []
    for identity in ids:
        sik = core.gen_sign_key(pks[identity], ku1.key_update)
        signatures.append(core.sign(sik, {"identity": identity, "event": "NORMAL", "epoch": ku1.epoch}))
    agg = core.agg_sign(signatures)
    print("epoch 1 aggregate verify:", core.agg_verify(agg, pks, ku1.key_update))

    ku2 = manager.revoke_identity("OBU_003", reason="malicious message injection detected")
    print("after revocation:", ku2.to_safe_dict())

    try:
        core.gen_sign_key(pks["OBU_003"], ku2.key_update)
    except PermissionError as exc:
        print("revoked signer blocked:", exc)

    legal = [identity for identity in ids if identity != "OBU_003"]
    signatures2 = []
    for identity in legal:
        sik = core.gen_sign_key(pks[identity], ku2.key_update)
        signatures2.append(core.sign(sik, {"identity": identity, "event": "NORMAL", "epoch": ku2.epoch}))
    agg2 = core.agg_sign(signatures2)
    print("epoch 2 legal aggregate verify:", core.agg_verify(agg2, pks, ku2.key_update))

    print("audit:", manager.registry.audit_summary())
    print("events:")
    for event in manager.registry.events:
        print(" -", event.to_dict())


if __name__ == "__main__":
    main()
