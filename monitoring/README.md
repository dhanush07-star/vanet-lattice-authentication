# Monitoring Plan

Planned stack:

- Prometheus for metrics
- Grafana for dashboards
- OpenTelemetry for instrumentation
- Jaeger for traces

Initial metrics:

- `obu_sign_latency_seconds`
- `fog_aggregate_verify_latency_seconds`
- `key_update_generation_latency_seconds`
- `revoked_message_rejections_total`
- `batch_verification_failures_total`
