import copy
import pytest
from crypto_core.reference_scheme import PaperReferenceCryptoCore
from crypto_core.kunodes import RevocationTree
from crypto_core.matrix_ops import mat_vec_mul, vec_add, vec_scalar_mul


def test_reference_single_signature_verifies_with_paper_equation():
    core = PaperReferenceCryptoCore(seed=7)
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=[], epoch=10)
    sik = core.gen_sign_key(sk, ku)
    sig = core.sign(sik, {"event": "BRAKE", "speed": 41})
    assert core.verify(sig, sk, ku)


def test_reference_signature_rejects_modified_r_even_if_message_same():
    core = PaperReferenceCryptoCore(seed=7)
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=[], epoch=10)
    sig = core.sign(core.gen_sign_key(sk, ku), {"event": "BRAKE", "speed": 41})
    sig.r = [(x + 1) % core.params.q for x in sig.r]
    assert not core.verify(sig, sk, ku)


def test_reference_aggregate_equation_and_verify():
    core = PaperReferenceCryptoCore(seed=11)
    ids = [f"OBU_{i:03d}" for i in range(1, 7)]
    pks = {identity: core.key_ext(identity) for identity in ids}
    ku = core.key_update(ids, revoked=[], epoch=3)
    signatures = []
    for identity in ids:
        msg = {"identity": identity, "event": "NORMAL", "epoch": 3}
        signatures.append(core.sign(core.gen_sign_key(pks[identity], ku), msg))
    agg = core.agg_sign(signatures)
    assert core.agg_verify(agg, pks, ku)

    # Direct algebraic check: A*Z = sum(r_i + (u_id+u_T)c_i).
    lhs = mat_vec_mul(core.mpk.A, agg.Z, core.params.q)
    rhs_terms = []
    for sig in signatures:
        u_combined = vec_add(pks[sig.identity].u_id, ku.public_u_t[sig.identity], core.params.q)
        rhs_terms.append(vec_add(sig.r, vec_scalar_mul(u_combined, sig.c, core.params.q), core.params.q))
    rhs = [sum(items) % core.params.q for items in zip(*rhs_terms)]
    assert lhs == rhs


def test_reference_revoked_identity_missing_from_keyupdate():
    core = PaperReferenceCryptoCore(seed=15)
    ids = ["OBU_001", "OBU_002", "OBU_003"]
    pks = {identity: core.key_ext(identity) for identity in ids}
    ku = core.key_update(ids, revoked=["OBU_002"], epoch=5)
    with pytest.raises(PermissionError):
        core.gen_sign_key(pks["OBU_002"], ku)
    assert "OBU_002" not in ku.public_u_t


def test_kunodes_cover_legal_users_but_not_revoked_users():
    ids = [f"OBU_{i:03d}" for i in range(1, 9)]
    revoked = {"OBU_002", "OBU_007"}
    tree = RevocationTree(ids)
    ku_nodes = tree.ku_nodes(revoked)
    for identity in ids:
        if identity in revoked:
            assert not tree.is_covered(identity, ku_nodes)
        else:
            assert tree.is_covered(identity, ku_nodes)


def test_invalid_isolation_finds_tampered_message():
    core = PaperReferenceCryptoCore(seed=21)
    ids = [f"OBU_{i:03d}" for i in range(1, 9)]
    pks = {identity: core.key_ext(identity) for identity in ids}
    ku = core.key_update(ids, revoked=[], epoch=8)
    signatures = []
    for identity in ids:
        signatures.append(core.sign(core.gen_sign_key(pks[identity], ku), {"identity": identity, "speed": 40}))
    signatures[3] = copy.deepcopy(signatures[3])
    signatures[3].message = {"identity": ids[3], "speed": 999}
    bad = core.isolate_invalid_signatures(signatures, pks, ku)
    assert len(bad) == 1
    assert bad[0].identity == ids[3]
