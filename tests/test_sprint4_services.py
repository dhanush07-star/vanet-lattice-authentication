from __future__ import annotations

from fastapi.testclient import TestClient

from cloud_pkg_service.main import app as cloud_app
from fog_verifier.main import app as fog_app
from obu_client.main import app as obu_app
from rsu_forwarder.main import app as rsu_app


cloud = TestClient(cloud_app)
fog = TestClient(fog_app)
obu = TestClient(obu_app)
rsu = TestClient(rsu_app)


def reset_all() -> None:
    assert cloud.post("/admin/reset").status_code == 200
    assert fog.post("/admin/reset").status_code == 200
    assert obu.post("/admin/reset").status_code == 200
    assert rsu.post("/admin/reset").status_code == 200


def register_identities(identities):
    keys = {}
    for identity in identities:
        resp = cloud.post("/register", json={"identity": identity, "entity_type": "OBU"})
        assert resp.status_code == 200, resp.text
        keys[identity] = resp.json()["identity_key"]
    ku_resp = cloud.post("/key-update/full", json={"epoch": 1})
    assert ku_resp.status_code == 200, ku_resp.text
    public_keys = cloud.get("/public-keys/full").json()
    return keys, public_keys, ku_resp.json()["key_update_full"]


def sign_with_obu(identity: str, identity_key: dict, key_update: dict, event: dict) -> dict:
    resp = obu.post(
        "/configure",
        json={"identity": identity, "identity_key": identity_key, "key_update": key_update},
    )
    assert resp.status_code == 200, resp.text
    sign_resp = obu.post("/sign", json={"event": event})
    assert sign_resp.status_code == 200, sign_resp.text
    return sign_resp.json()["signature"]


def test_sprint4_http_end_to_end_valid_batch_flow():
    reset_all()
    identities = ["OBU_001", "OBU_002", "OBU_003"]
    keys, public_keys, key_update = register_identities(identities)

    fog_config = fog.post("/configure", json={"public_keys": public_keys, "key_update": key_update})
    assert fog_config.status_code == 200, fog_config.text

    for index, identity in enumerate(identities, start=1):
        sig = sign_with_obu(
            identity,
            keys[identity],
            key_update,
            {"identity": identity, "event": "NORMAL", "speed": 35 + index},
        )
        recv = rsu.post("/receive", json={"signature": sig})
        assert recv.status_code == 200, recv.text

    flush = rsu.post("/flush")
    assert flush.status_code == 200, flush.text
    batch = flush.json()["signatures"]
    assert len(batch) == 3

    verified = fog.post("/verify-batch", json={"signatures": batch, "isolate_invalid": True})
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["accepted"] is True
    assert body["bad_count"] == 0
    assert body["batch_size"] == 3
    assert body["aggregate_signature"] is not None


def test_sprint4_fog_rejects_tampered_message_from_rsu_batch():
    reset_all()
    identities = ["OBU_011", "OBU_012"]
    keys, public_keys, key_update = register_identities(identities)
    assert fog.post("/configure", json={"public_keys": public_keys, "key_update": key_update}).status_code == 200

    sig1 = sign_with_obu("OBU_011", keys["OBU_011"], key_update, {"identity": "OBU_011", "event": "NORMAL"})
    sig2 = sign_with_obu("OBU_012", keys["OBU_012"], key_update, {"identity": "OBU_012", "event": "NORMAL"})
    sig2["message"] = {"identity": "OBU_012", "event": "MALICIOUS_TAMPER"}

    verified = fog.post("/verify-batch", json={"signatures": [sig1, sig2], "isolate_invalid": True})
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["accepted"] is False
    assert body["bad_count"] == 1
    assert body["bad_identities"] == ["OBU_012"]


def test_sprint4_revoked_obu_stale_signature_is_isolated():
    reset_all()
    identities = ["OBU_021", "OBU_022"]
    keys, public_keys, ku_epoch1 = register_identities(identities)

    stale_revoked_sig = sign_with_obu(
        "OBU_022",
        keys["OBU_022"],
        ku_epoch1,
        {"identity": "OBU_022", "event": "NORMAL", "nonce": 1},
    )

    revoke = cloud.post("/revoke", json={"identity": "OBU_022", "reason": "compromised", "rotate_epoch": True})
    assert revoke.status_code == 200, revoke.text
    ku_epoch2 = revoke.json()["key_update_full"]
    public_keys = cloud.get("/public-keys/full").json()
    assert fog.post("/configure", json={"public_keys": public_keys, "key_update": ku_epoch2}).status_code == 200

    fresh_legal_sig = sign_with_obu(
        "OBU_021",
        keys["OBU_021"],
        ku_epoch2,
        {"identity": "OBU_021", "event": "NORMAL", "nonce": 2},
    )

    verified = fog.post(
        "/verify-batch",
        json={"signatures": [fresh_legal_sig, stale_revoked_sig], "isolate_invalid": True},
    )
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["accepted"] is False
    assert body["bad_identities"] == ["OBU_022"]


def test_sprint4_service_health_endpoints():
    assert cloud.get("/health").json()["status"] == "ok"
    assert fog.get("/health").json()["status"] == "ok"
    assert obu.get("/health").json()["status"] == "ok"
    assert rsu.get("/health").json()["status"] == "ok"
