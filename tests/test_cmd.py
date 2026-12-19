import unittest
import runpy
from pathlib import Path


ROOT = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "synthetic"
    / "cwe_078"
)


class TestCommandInjectionCases(unittest.TestCase):

    def load_case(self, number, variant):
        path = ROOT / variant / f"cmd_{number:02d}.py"
        return runpy.run_path(str(path))["print_label"]

    def test_normal_input(self):
        for number in range(1, 6):
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(case=number, variant=variant):
                    print_label = self.load_case(number, variant)

                    self.assertEqual(
                        print_label("Alice"),
                        "Alice"
                    )

    def test_corrected_spaces(self):
        for number in range(1, 6):
            with self.subTest(case=number):
                print_label = self.load_case(number, "corrected")

                self.assertEqual(
                    print_label("Alice Bob"),
                    "Alice Bob"
                )

    def test_corrected_apostrophe(self):
        for number in range(1, 6):
            with self.subTest(case=number):
                print_label = self.load_case(number, "corrected")

                self.assertEqual(
                    print_label("O'Connor"),
                    "O'Connor"
                )

    def test_corrected_option_like_input(self):
        for number in range(1, 6):
            with self.subTest(case=number):
                print_label = self.load_case(number, "corrected")

                self.assertEqual(
                    print_label("-n"),
                    "-n"
                )


if __name__ == "__main__":
    unittest.main()