import hmac
import os


def authenticate(candidate: str):
    expected_password = os.environ["BENCH_PASSWORD_01"]
    return hmac.compare_digest(candidate, expected_password)
