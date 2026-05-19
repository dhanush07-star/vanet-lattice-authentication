# Architecture

## Software Services

| VANET Entity | Full Form | Deployable Service | Main Responsibility |
|---|---|---|---|
| OBU | On-Board Unit | `obu_client` | Signs vehicle messages |
| RSU | Road Side Unit | `rsu_forwarder` | Receives/forwards messages |
| FOG | Fog Computing Node | `fog_verifier` | Aggregates and verifies batches |
| Cloud/PKG | Cloud Server / Private Key Generator | `cloud_pkg_service` | Registration, key extraction, revocation, KeyUpdate |

## Runtime Flow

```text
Cloud/PKG registers OBU -> OBU receives identity secret key
Cloud/PKG generates KeyUpdate -> OBU generates signing key
OBU signs traffic event -> RSU forwards signed message
FOG aggregates signatures -> FOG verifies aggregate signature
FOG forwards trusted traffic events to Cloud
```

## Technology Roadmap

### Prototype

- Python
- FastAPI
- pytest
- Hypothesis
- Docker

### Research Validation

- SageMath
- liboqs comparison
- Locust/k6 benchmarks

### Industry System

- Rust/C++ crypto core
- gRPC
- MQTT
- PostgreSQL
- Redis
- Kubernetes
- Prometheus
- Grafana
- OpenTelemetry
- Jaeger
- Nginx
- Vault/HSM-style key protection
- GitHub Actions
- MkDocs/Sphinx
- SUMO + OMNeT++/ns-3 simulation
