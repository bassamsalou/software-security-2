import os

def authenticate(candidate):
    return candidate == os.environ["DEMO_PASSWORD"]  # target
