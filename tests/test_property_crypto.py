import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, strategies as st

from crypto_core.core import PrototypeCryptoCore


@given(
    identity=st.text(min_size=1, max_size=20).filter(lambda s: "|" not in s),
    speed=st.integers(min_value=0, max_value=200),
    epoch=st.integers(min_value=1, max_value=20),
)
def test_property_valid_signature_always_verifies(identity, speed, epoch):
    core = PrototypeCryptoCore()
    sk = core.key_ext(identity)
    ku = core.key_update([identity], revoked=[], epoch=epoch)
    sik = core.gen_sign_key(sk, ku)
    msg = {"speed": speed, "event": "NORMAL"}
    sig = core.sign(sik, msg)
    assert core.verify(sig, sk, ku)
