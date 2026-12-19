import hmac


def authenticate(candidate: str, password: str = "DEMO_ONLY_PASSWORD_04"):
    return hmac.compare_digest(candidate, password)
