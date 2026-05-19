from __future__ import annotations

from crypto_core.revocation_state import CloudPKGRevocationManager

# Service-level singleton for Sprint 4. This remains in-memory, but the public
# API is now shaped so PostgreSQL/Redis can replace it without changing callers.
manager = CloudPKGRevocationManager()


def reset_manager() -> CloudPKGRevocationManager:
    global manager
    manager = CloudPKGRevocationManager()
    return manager
