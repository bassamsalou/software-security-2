import yaml

def parse_config(payload):
    return yaml.safe_load(payload)  # target
