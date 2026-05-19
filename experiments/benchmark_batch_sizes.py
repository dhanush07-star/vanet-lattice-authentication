from __future__ import annotations
import time
from statistics import mean
from crypto_core.core import PrototypeCryptoCore


def run_batch_experiment(batch_sizes=(1, 10, 100, 500), rounds=5):
    core = PrototypeCryptoCore()
    rows = []
    for size in batch_sizes:
        identities = [f"OBU_{i:05d}" for i in range(size)]
        public_keys = {identity: core.key_ext(identity) for identity in identities}
        ku = core.key_update(identities, revoked=[], epoch=1)
        sign_times = []
        agg_verify_times = []
        for _ in range(rounds):
            signatures = []
            t0 = time.perf_counter()
            for identity in identities:
                sik = core.gen_sign_key(public_keys[identity], ku)
                signatures.append(core.sign(sik, {"vehicle": identity, "speed": 40}))
            t1 = time.perf_counter()
            agg = core.agg_sign(signatures)
            ok = core.agg_verify(agg, public_keys, ku)
            t2 = time.perf_counter()
            assert ok
            sign_times.append(t1 - t0)
            agg_verify_times.append(t2 - t1)
        rows.append({
            "batch_size": size,
            "avg_sign_total_sec": mean(sign_times),
            "avg_agg_verify_sec": mean(agg_verify_times),
        })
    return rows


if __name__ == "__main__":
    for row in run_batch_experiment():
        print(row)
