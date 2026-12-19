import os


def authorization_header():
    token = os.environ["BENCH_TOKEN_02"]
    return {"Authorization": f"Bearer {token}"}
