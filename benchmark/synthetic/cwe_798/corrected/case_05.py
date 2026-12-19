import os

def headers():
    api_key = os.environ["DEMO_API_KEY"]  # target
    return {"X-API-Key": api_key}
