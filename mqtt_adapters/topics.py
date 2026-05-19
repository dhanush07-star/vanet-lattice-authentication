from __future__ import annotations

OBU_TO_RSU_TOPIC = "vanet/obu/{identity}/signature"
RSU_TO_FOG_TOPIC = "vanet/rsu/{rsu_id}/batch"
CLOUD_KEYUPDATE_TOPIC = "vanet/cloud/keyupdate/{epoch}"
CLOUD_REVOCATION_TOPIC = "vanet/cloud/revocation"


def obu_signature_topic(identity: str) -> str:
    return OBU_TO_RSU_TOPIC.format(identity=identity)


def rsu_batch_topic(rsu_id: str) -> str:
    return RSU_TO_FOG_TOPIC.format(rsu_id=rsu_id)


def keyupdate_topic(epoch: int) -> str:
    return CLOUD_KEYUPDATE_TOPIC.format(epoch=epoch)
