import pytest
from crypto_core.core import PrototypeCryptoCore


def test_valid_single_signature_verifies():
    core = PrototypeCryptoCore()
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=[], epoch=1)
    sik = core.gen_sign_key(sk, ku)
    sig = core.sign(sik, {"event": "NORMAL", "speed": 42})
    assert core.verify(sig, sk, ku)


def test_tampered_message_fails():
    core = PrototypeCryptoCore()
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=[], epoch=1)
    sik = core.gen_sign_key(sk, ku)
    sig = core.sign(sik, {"event": "NORMAL", "speed": 42})
    sig.message = {"event": "FAKE", "speed": 120}
    assert not core.verify(sig, sk, ku)


def test_revoked_obu_cannot_generate_signing_key():
    core = PrototypeCryptoCore()
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=["OBU_001"], epoch=2)
    with pytest.raises(PermissionError):
        core.gen_sign_key(sk, ku)


def test_aggregate_signature_verifies():
    core = PrototypeCryptoCore()
    identities = ["OBU_001", "OBU_002", "OBU_003", "OBU_004"]
    public_keys = {identity: core.key_ext(identity) for identity in identities}
    ku = core.key_update(identities, revoked=[], epoch=1)
    signatures = []
    for identity in identities:
        sik = core.gen_sign_key(public_keys[identity], ku)
        signatures.append(core.sign(sik, {"identity": identity, "event": "NORMAL"}))
    agg = core.agg_sign(signatures)
    assert core.agg_verify(agg, public_keys, ku)


def test_aggregate_fails_when_one_signature_tampered():
    core = PrototypeCryptoCore()
    identities = ["OBU_001", "OBU_002", "OBU_003"]
    public_keys = {identity: core.key_ext(identity) for identity in identities}
    ku = core.key_update(identities, revoked=[], epoch=1)
    signatures = []
    for identity in identities:
        sik = core.gen_sign_key(public_keys[identity], ku)
        signatures.append(core.sign(sik, {"identity": identity, "event": "NORMAL"}))
    signatures[1].message = {"identity": "OBU_002", "event": "MALICIOUS_CHANGE"}
    agg = core.agg_sign(signatures)
    assert not core.agg_verify(agg, public_keys, ku)
