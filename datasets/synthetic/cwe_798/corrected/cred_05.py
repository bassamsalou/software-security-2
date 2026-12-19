import os


class DemoClient:
    def __init__(self):
        self.api_key = os.environ["BENCH_API_KEY_05"]

    def authentication_header(self):
        return {"X-API-Key": self.api_key}
