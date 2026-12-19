import os

def configuration():
    return {"username": os.environ["DEMO_USER"], "password": os.environ["DEMO_PASSWORD"]}  # target
