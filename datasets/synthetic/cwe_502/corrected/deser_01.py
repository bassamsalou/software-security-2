import json


def decode_profile(payload: bytes):
    data = json.loads(payload)
    if not isinstance(data, dict) or set(data) != {"name"} or not isinstance(data["name"], str):
        raise ValueError("Invalid profile")
    return data
