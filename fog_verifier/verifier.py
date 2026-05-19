from __future__ import annotations

from typing import Dict, List

from crypto_core.reference_scheme import PaperReferenceCryptoCore
from crypto_core.types import AggregateSignature, IdentitySecretKey, KeyUpdate, Signature


class FOGVerifier:
    """FOG verifier and aggregator runtime.

    This component owns the expensive edge-side authentication path: aggregate a
    batch of OBU signatures, verify it once, and isolate invalid signatures when
    aggregate verification fails.
    """

    def __init__(self, core: PaperReferenceCryptoCore):
        self.core = core
        self.public_keys: Dict[str, IdentitySecretKey] = {}
        self.key_update: KeyUpdate | None = None

    def configure(self, public_keys: Dict[str, IdentitySecretKey], key_update: KeyUpdate) -> None:
        self.public_keys = dict(public_keys)
        self.key_update = key_update

    def configured(self) -> bool:
        return bool(self.public_keys) and self.key_update is not None

    def verify_batch(self, signatures: List[Signature]) -> tuple[bool, AggregateSignature | None, List[Signature]]:
        if self.key_update is None:
            raise LookupError("FOG has no KeyUpdate configured")
        if not signatures:
            return False, None, []
        bad: List[Signature] = []
        agg: AggregateSignature | None = None
        try:
            agg = self.core.agg_sign(signatures)
            accepted = self.core.agg_verify(agg, self.public_keys, self.key_update)
            if accepted:
                return True, agg, []
        except Exception:
            accepted = False
        bad = self.core.isolate_invalid_signatures(signatures, self.public_keys, self.key_update)
        return accepted, agg, bad

    def state(self) -> dict:
        return {
            "configured": self.configured(),
            "public_key_count": len(self.public_keys),
            "epoch": self.key_update.epoch if self.key_update else None,
            "revoked": self.key_update.revoked if self.key_update else [],
        }
