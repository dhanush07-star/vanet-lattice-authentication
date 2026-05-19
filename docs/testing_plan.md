# Testing Plan

## Correctness Tests

- Valid single signature passes.
- Valid aggregate signature passes.
- Tampered message fails.
- Tampered signature fails.
- Wrong identity fails.
- Wrong epoch fails.
- Revoked OBU fails.
- Missing KeyUpdate fails.

## Attack Tests

- Impersonation attack.
- Replay attack.
- Stale KeyUpdate attack.
- Malicious aggregator modifies `Z`.
- Malicious aggregator modifies `C` or `R`.
- Mixed batch with one invalid OBU.
- Revoked vehicle tries to continue signing.

## Performance Tests

- Signing latency.
- Single verification latency.
- Aggregate verification latency.
- Batch sizes: 10, 100, 1000, 5000.
- KeyUpdate generation latency.
- Revocation latency.
- CPU/memory usage.
- p50, p95, p99 latency.

## Property-Based Tests

Use Hypothesis to generate many identities, messages, epochs, and speeds.

Core invariant:

```text
For all valid identities and current KeyUpdates:
Verify(Sign(message)) = true
AggVerify(AggSign(valid signatures)) = true
```
