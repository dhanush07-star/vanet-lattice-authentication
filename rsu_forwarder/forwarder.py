from __future__ import annotations

from typing import List

from crypto_core.types import Signature


class RSUForwarder:
    """Road Side Unit forwarder runtime.

    RSU is intentionally lightweight: receive OBU signatures, run cheap packet
    sanity checks, queue them, and forward batches to a nearby FOG verifier.
    """

    def __init__(self, max_batch_size: int = 256):
        self.max_batch_size = max_batch_size
        self.queue: List[Signature] = []

    def receive_from_obu(self, sig: Signature) -> None:
        if not sig.identity or sig.epoch < 1:
            raise ValueError("malformed signature packet")
        if not isinstance(sig.z, list) or not isinstance(sig.r, list):
            raise ValueError("signature vectors must be lists")
        self.queue.append(sig)

    def ready(self) -> bool:
        return len(self.queue) >= self.max_batch_size

    def peek_batch(self) -> List[Signature]:
        return self.queue[:]

    def flush_batch(self) -> List[Signature]:
        batch = self.queue[:]
        self.queue.clear()
        return batch

    def reset(self) -> None:
        self.queue.clear()

    def state(self) -> dict:
        return {"queued": len(self.queue), "max_batch_size": self.max_batch_size, "ready": self.ready()}
