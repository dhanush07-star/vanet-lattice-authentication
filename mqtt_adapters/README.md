# Sprint 4 MQTT Adapter Plan

MQTT is used for vehicle-style communication:

- `vanet/obu/{identity}/signature`: OBU publishes signed traffic messages.
- `vanet/rsu/{rsu_id}/batch`: RSU publishes queued batches for FOG.
- `vanet/cloud/keyupdate/{epoch}`: Cloud publishes KeyUpdate metadata.
- `vanet/cloud/revocation`: Cloud publishes revocation events.

Sprint 4 keeps the adapter as a stable topic contract. Sprint 5/6 can connect it
to Mosquitto or EMQX using paho-mqtt/asyncio-mqtt.
