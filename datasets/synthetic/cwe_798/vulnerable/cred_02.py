SERVICE_TOKEN = "DEMO_ONLY_TOKEN_02"


def authorization_header():
    return {"Authorization": f"Bearer {SERVICE_TOKEN}"}
