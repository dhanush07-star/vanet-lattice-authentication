# Sprint 4 gRPC Adapter Plan

gRPC is used for low-latency service-to-service communication:

- RSU -> FOG: submit a batch for aggregate verification.
- FOG -> Cloud: submit accepted traffic events.
- Cloud -> FOG: distribute public keys and KeyUpdate state.

The `.proto` contract is included under `proto/vanet_auth.proto`. Code generation
is intentionally deferred so Sprint 4 stays runnable without requiring grpcio-tools.
