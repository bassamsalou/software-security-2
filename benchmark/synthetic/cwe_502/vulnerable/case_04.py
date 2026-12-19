import yaml

def parse_config(payload):
    return yaml.load(payload, Loader=yaml.Loader)  # target
