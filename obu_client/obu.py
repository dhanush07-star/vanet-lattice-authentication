from __future__ import annotations

from dataclasses import asdict
from typing import Any, Optional

from crypto_core.reference_scheme import PaperReferenceCryptoCore
from crypto_core.types import IdentitySecretKey, KeyUpdate, Signature


class OBUClient:
    """Vehicle-side deployable signer runtime.

    In production this service runs once per vehicle/OBU. It stores the OBU
    identity key in secure storage, receives the current KeyUpdate through a
    trusted channel, derives the signing key, and signs traffic messages.
    """

    def __init__(
        self,
        identity: str,
        core: PaperReferenceCryptoCore,
        sk: IdentitySecretKey,
        key_update: Optional[KeyUpdate] = None,
    ):
        self.identity = identity
        self.core = core
        self.sk = sk
        self.key_update = key_update

    def update_key_update(self, ku: KeyUpdate) -> None:
        self.key_update = ku

    def sign_vehicle_event(self, event: dict[str, Any]) -> Signature:
        if self.key_update is None:
            raise LookupError("OBU has no KeyUpdate configured")
        if event.get("identity") not in (None, self.identity):
            raise ValueError("event identity does not match OBU identity")
        enriched_event = dict(event)
        enriched_event.setdefault("identity", self.identity)
        enriched_event.setdefault("epoch", self.key_update.epoch)
        sik = self.core.gen_sign_key(self.sk, self.key_update)
        return self.core.sign(sik, enriched_event)

    def state(self) -> dict:
        return {
            "identity": self.identity,
            "configured": self.key_update is not None,
            "epoch": self.key_update.epoch if self.key_update else None,
        }


def local_demo() -> None:
    core = PaperReferenceCryptoCore()
    sk = core.key_ext("OBU_001")
    ku = core.key_update(["OBU_001"], revoked=[], epoch=1)
    obu = OBUClient("OBU_001", core, sk, ku)
    sig = obu.sign_vehicle_event({"event": "BRAKE", "speed": 20})
    print(asdict(sig))


if __name__ == "__main__":
    local_demo()
