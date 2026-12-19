import sqlite3
import unittest
import runpy
from pathlib import Path


ROOT = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "synthetic"
    / "cwe_089"
)


class TestSQL01(unittest.TestCase):

    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.addCleanup(self.connection.close)

        self.connection.execute(
            "CREATE TABLE users (username TEXT)"
        )

        self.connection.executemany(
            "INSERT INTO users VALUES (?)",
            [("Alice",), ("Bob",), ("O'Connor",)]
        )

        self.vulnerable = runpy.run_path(
            str(ROOT / "vulnerable" / "sql_01.py")
        )["find_user"]

        self.corrected = runpy.run_path(
            str(ROOT / "corrected" / "sql_01.py")
        )["find_user"]

    def test_normal_input(self):
        for implementation in [
            self.vulnerable,
            self.corrected
        ]:
            with self.subTest(implementation=implementation):
                self.assertEqual(
                    implementation(self.connection, "Alice"),
                    [("Alice",)]
                )

                self.assertEqual(
                    implementation(self.connection, "Unknown"),
                    []
                )

    def test_corrected_apostrophe(self):
        self.assertEqual(
            self.corrected(self.connection, "O'Connor"),
            [("O'Connor",)]
        )

    def test_vulnerable_apostrophe(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.vulnerable(self.connection, "O'Connor")


if __name__ == "__main__":
    unittest.main()