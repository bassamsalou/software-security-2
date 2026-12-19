import yaml

def parse_config(payload):
    return yaml.unsafe_load(payload)  # target
