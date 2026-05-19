from .core import PrototypeCryptoCore


def run_demo() -> None:
    core = PrototypeCryptoCore()
    identities = ["OBU_001", "OBU_002", "OBU_003"]
    public_keys = {identity: core.key_ext(identity) for identity in identities}
    ku = core.key_update(identities, revoked=[], epoch=1)

    signatures = []
    for identity in identities:
        sik = core.gen_sign_key(public_keys[identity], ku)
        msg = {"speed": 40, "event": "NORMAL", "vehicle": identity}
        sig = core.sign(sik, msg)
        assert core.verify(sig, public_keys[identity], ku)
        signatures.append(sig)

    agg = core.agg_sign(signatures)
    assert core.agg_verify(agg, public_keys, ku)
    print("Demo passed: valid OBU signatures aggregate and verify successfully.")


if __name__ == "__main__":
    run_demo()
