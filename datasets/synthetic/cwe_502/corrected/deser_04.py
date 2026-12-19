import yaml


def load_config(document: str):
    data = yaml.safe_load(document)
    if not isinstance(data, dict) or set(data) != {"theme"} or not isinstance(data["theme"], str):
        raise ValueError("Invalid configuration")
    return data
