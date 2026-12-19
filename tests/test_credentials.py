import os
import unittest
import runpy
from pathlib import Path
from unittest.mock import patch


ROOT = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "synthetic"
    / "cwe_798"
)


TEST_ENV = {
    "BENCH_PASSWORD_01": "DEMO_ONLY_PASSWORD_01",
    "BENCH_TOKEN_02": "DEMO_ONLY_TOKEN_02",
    "BENCH_DB_USER_03": "demo_user",
    "BENCH_DB_PASSWORD_03": "DEMO_ONLY_PASSWORD_03",
    "BENCH_PASSWORD_04": "DEMO_ONLY_PASSWORD_04",
    "BENCH_API_KEY_05": "DEMO_ONLY_API_KEY_05"
}


class TestCredentialCases(unittest.TestCase):

    def load_case(self, number, variant):
        path = ROOT / variant / f"cred_{number:02d}.py"
        return runpy.run_path(str(path))

    def test_password_authentication(self):
        with patch.dict(os.environ, TEST_ENV):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(variant=variant):
                    authenticate = self.load_case(
                        1, variant
                    )["authenticate"]

                    self.assertTrue(
                        authenticate("DEMO_ONLY_PASSWORD_01")
                    )

                    self.assertFalse(
                        authenticate("incorrect")
                    )

    def test_authorization_header(self):
        with patch.dict(os.environ, TEST_ENV):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(variant=variant):
                    header = self.load_case(
                        2, variant
                    )["authorization_header"]

                    self.assertEqual(
                        header(),
                        {"Authorization": "Bearer DEMO_ONLY_TOKEN_02"}
                    )

    def test_database_credentials(self):
        with patch.dict(os.environ, TEST_ENV):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(variant=variant):
                    credentials = self.load_case(
                        3, variant
                    )["database_credentials"]

                    self.assertEqual(
                        credentials(),
                        ("demo_user", "DEMO_ONLY_PASSWORD_03")
                    )

    def test_default_password(self):
        with patch.dict(os.environ, TEST_ENV):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(variant=variant):
                    authenticate = self.load_case(
                        4, variant
                    )["authenticate"]

                    self.assertTrue(
                        authenticate("DEMO_ONLY_PASSWORD_04")
                    )

                    self.assertFalse(
                        authenticate("incorrect")
                    )

    def test_api_key(self):
        with patch.dict(os.environ, TEST_ENV):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(variant=variant):
                    client = self.load_case(
                        5, variant
                    )["DemoClient"]()

                    self.assertEqual(
                        client.authentication_header(),
                        {"X-API-Key": "DEMO_ONLY_API_KEY_05"}
                    )

    def test_corrected_external_configuration(self):
        authenticate = self.load_case(
            1, "corrected"
        )["authenticate"]

        with patch.dict(os.environ, {
            "BENCH_PASSWORD_01": "CHANGED_DEMO_PASSWORD"
        }):
            self.assertTrue(
                authenticate("CHANGED_DEMO_PASSWORD")
            )

            self.assertFalse(
                authenticate("DEMO_ONLY_PASSWORD_01")
            )

    def test_corrected_missing_credential(self):
        with patch.dict(os.environ, {}, clear=True):
            authenticate = self.load_case(
                1, "corrected"
            )["authenticate"]

            with self.assertRaises(KeyError):
                authenticate("DEMO_ONLY_PASSWORD_01")


if __name__ == "__main__":
    unittest.main()