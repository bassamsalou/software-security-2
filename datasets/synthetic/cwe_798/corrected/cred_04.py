import hmac
import os


def authenticate(candidate: str, password: str | None = None):
    if password is None:
        password = os.environ["BENCH_PASSWORD_04"]
    return hmac.compare_digest(candidate, password)
