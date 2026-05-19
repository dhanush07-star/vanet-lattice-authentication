from crypto_core.reference_scheme import PaperReferenceCryptoCore


def main() -> None:
    core = PaperReferenceCryptoCore(seed=2026)
    identities = ["OBU_001", "OBU_002", "OBU_003", "OBU_004"]
    public_keys = {identity: core.key_ext(identity) for identity in identities}
    ku = core.key_update(identities, revoked=["OBU_004"], epoch=1)

    signatures = []
    for identity in identities[:-1]:
        sik = core.gen_sign_key(public_keys[identity], ku)
        sig = core.sign(sik, {"identity": identity, "event": "NORMAL_STATUS", "speed": 42})
        signatures.append(sig)
        print(f"single verify {identity}:", core.verify(sig, public_keys[identity], ku))

    try:
        core.gen_sign_key(public_keys["OBU_004"], ku)
    except PermissionError as exc:
        print("revocation check:", exc)

    agg = core.agg_sign(signatures)
    print("aggregate verify:", core.agg_verify(agg, public_keys, ku))
    print("KUNode metadata:", getattr(ku, "ku_nodes", []))


if __name__ == "__main__":
    main()
