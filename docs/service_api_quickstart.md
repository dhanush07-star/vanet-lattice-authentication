# Service API Quickstart

This quickstart shows the Sprint-4 HTTP service flow.

1. Register vehicles through Cloud/PKG.
2. Generate a full KeyUpdate.
3. Configure FOG with public keys and KeyUpdate.
4. Configure OBU with its private identity key and KeyUpdate.
5. Ask OBU to sign a vehicle event.
6. Send the signature to RSU.
7. Flush RSU batch and verify it at FOG.

The automated version of this flow is in `tests/test_sprint4_services.py`.
