import yaml


def load_scores(document: str):
    data = yaml.unsafe_load(document)
    return data
