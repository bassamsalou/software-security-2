import json


def restore(payload: bytes):
    return json.loads(payload)


def decode_settings(payload: bytes):
    data = restore(payload)
    if not isinstance(data, dict) or set(data) != {"enabled"} or type(data["enabled"]) is not bool:
        raise ValueError("Invalid settings")
    return data
