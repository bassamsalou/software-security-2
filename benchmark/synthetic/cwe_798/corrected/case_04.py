import os

def authenticate(password):
    return password == os.environ["DEMO_PASSWORD"]  # target
