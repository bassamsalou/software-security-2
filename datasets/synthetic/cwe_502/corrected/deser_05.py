import yaml


def load_scores(document: str):
    data = yaml.safe_load(document)
    if not isinstance(data, list) or not all(type(item) is int for item in data):
        raise ValueError("Invalid scores")
    return data
