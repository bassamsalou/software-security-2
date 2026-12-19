import os


def database_credentials():
    settings = {
        "username": os.environ["BENCH_DB_USER_03"],
        "password": os.environ["BENCH_DB_PASSWORD_03"]
    }
    return settings["username"], settings["password"]
