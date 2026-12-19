import io
import json
import pickle
import unittest
import runpy
import yaml
from pathlib import Path


ROOT = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "synthetic"
    / "cwe_502"
)


class TestDeserializationCases(unittest.TestCase):

    def load_case(self, number, variant):
        path = ROOT / variant / f"deser_{number:02d}.py"
        return runpy.run_path(str(path))

    def test_profile(self):
        data = {"name": "Alice"}

        vulnerable = self.load_case(
            1, "vulnerable"
        )["decode_profile"]

        corrected = self.load_case(
            1, "corrected"
        )["decode_profile"]

        self.assertEqual(
            vulnerable(pickle.dumps(data)),
            data
        )

        self.assertEqual(
            corrected(json.dumps(data).encode()),
            data
        )

    def test_tags(self):
        data = ["python", "security"]

        vulnerable = self.load_case(
            2, "vulnerable"
        )["load_tags"]

        corrected = self.load_case(
            2, "corrected"
        )["load_tags"]

        self.assertEqual(
            vulnerable(io.BytesIO(pickle.dumps(data))),
            data
        )

        self.assertEqual(
            corrected(io.BytesIO(json.dumps(data).encode())),
            data
        )

    def test_settings(self):
        data = {"enabled": True}

        vulnerable = self.load_case(
            3, "vulnerable"
        )["decode_settings"]

        corrected = self.load_case(
            3, "corrected"
        )["decode_settings"]

        self.assertEqual(
            vulnerable(pickle.dumps(data)),
            data
        )

        self.assertEqual(
            corrected(json.dumps(data).encode()),
            data
        )

    def test_yaml_config(self):
        data = {"theme": "light"}
        document = yaml.safe_dump(data)

        for variant in ["vulnerable", "corrected"]:
            with self.subTest(variant=variant):
                load_config = self.load_case(
                    4, variant
                )["load_config"]

                self.assertEqual(
                    load_config(document),
                    data
                )

    def test_yaml_scores(self):
        data = [1, 2, 3]
        document = yaml.safe_dump(data)

        for variant in ["vulnerable", "corrected"]:
            with self.subTest(variant=variant):
                load_scores = self.load_case(
                    5, variant
                )["load_scores"]

                self.assertEqual(
                    load_scores(document),
                    data
                )

    def test_corrected_invalid_structure(self):
        profile = self.load_case(
            1, "corrected"
        )["decode_profile"]

        tags = self.load_case(
            2, "corrected"
        )["load_tags"]

        settings = self.load_case(
            3, "corrected"
        )["decode_settings"]

        config = self.load_case(
            4, "corrected"
        )["load_config"]

        scores = self.load_case(
            5, "corrected"
        )["load_scores"]

        invalid_cases = [
            (profile, b'["Alice"]'),
            (tags, io.BytesIO(b'[1, 2, 3]')),
            (settings, b'{"enabled": "yes"}'),
            (config, "theme: 123"),
            (scores, "[red, blue]")
        ]

        for function, payload in invalid_cases:
            with self.subTest(function=function.__name__):
                with self.assertRaises(ValueError):
                    function(payload)


if __name__ == "__main__":
    unittest.main()