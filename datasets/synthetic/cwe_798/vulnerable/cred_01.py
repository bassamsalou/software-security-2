import hmac


def authenticate(candidate: str):
    expected_password = "DEMO_ONLY_PASSWORD_01"
    return hmac.compare_digest(candidate, expected_password)
