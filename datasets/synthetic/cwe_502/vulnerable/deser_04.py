import yaml


def load_config(document: str):
    return yaml.load(document, Loader=yaml.Loader)
