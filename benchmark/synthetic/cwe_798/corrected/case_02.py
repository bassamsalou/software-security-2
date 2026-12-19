import os

def headers(token=None):
    if token is None:
        token = os.environ["DEMO_TOKEN"]  # target
    return {"Authorization": "Bearer " + token}
