import json


def load_tags(stream):
    data = json.load(stream)
    if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
        raise ValueError("Invalid tags")
    return data
