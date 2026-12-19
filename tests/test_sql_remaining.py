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


class TestRemainingSQLCases(unittest.TestCase):

    def create_database(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)

        connection.execute(
            "CREATE TABLE users (username TEXT)"
        )

        connection.executemany(
            "INSERT INTO users VALUES (?)",
            [("Alice",), ("Bob",), ("O'Connor",)]
        )

        return connection

    def load_case(self, number, variant):
        path = ROOT / variant / f"sql_{number:02d}.py"
        return runpy.run_path(str(path))

    def test_sql_02_and_03_normal_input(self):
        connection = self.create_database()

        for number in [2, 3]:
            for variant in ["vulnerable", "corrected"]:
                with self.subTest(case=number, variant=variant):
                    find_user = self.load_case(
                        number, variant
                    )["find_user"]

                    self.assertEqual(
                        find_user(connection, "Alice"),
                        [("Alice",)]
                    )

                    self.assertEqual(
                        find_user(connection, "Unknown"),
                        []
                    )

    def test_sql_02_and_03_corrected_apostrophe(self):
        connection = self.create_database()

        for number in [2, 3]:
            with self.subTest(case=number):
                find_user = self.load_case(
                    number, "corrected"
                )["find_user"]

                self.assertEqual(
                    find_user(connection, "O'Connor"),
                    [("O'Connor",)]
                )

    def test_sql_04_multiple_names(self):
        connection = self.create_database()

        for variant in ["vulnerable", "corrected"]:
            with self.subTest(variant=variant):
                find_users = self.load_case(
                    4, variant
                )["find_users"]

                self.assertEqual(
                    find_users(connection, ["Alice", "Bob"]),
                    [("Alice",), ("Bob",)]
                )

                self.assertEqual(
                    find_users(connection, []),
                    []
                )

    def test_sql_04_corrected_apostrophe(self):
        connection = self.create_database()

        find_users = self.load_case(
            4, "corrected"
        )["find_users"]

        self.assertEqual(
            find_users(connection, ["O'Connor"]),
            [("O'Connor",)]
        )

    def test_sql_05_normal_update(self):
        for variant in ["vulnerable", "corrected"]:
            with self.subTest(variant=variant):
                connection = self.create_database()

                rename_user = self.load_case(
                    5, variant
                )["rename_user"]

                self.assertEqual(
                    rename_user(connection, "Alice", "Carol"),
                    1
                )

                result = connection.execute(
                    "SELECT username FROM users WHERE username = ?",
                    ("Carol",)
                ).fetchall()

                self.assertEqual(result, [("Carol",)])

    def test_sql_05_corrected_apostrophe(self):
        connection = self.create_database()

        rename_user = self.load_case(
            5, "corrected"
        )["rename_user"]

        self.assertEqual(
            rename_user(connection, "O'Connor", "D'Arcy"),
            1
        )

        result = connection.execute(
            "SELECT username FROM users WHERE username = ?",
            ("D'Arcy",)
        ).fetchall()

        self.assertEqual(result, [("D'Arcy",)])


if __name__ == "__main__":
    unittest.main()