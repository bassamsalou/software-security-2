"""Benign functional checks of the corrected synthetic examples only."""
import importlib.util
import io
import os
import sqlite3
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(cwe, i):
    path=ROOT/f"benchmark/synthetic/cwe_{cwe}/corrected/case_{i:02}.py"
    spec=importlib.util.spec_from_file_location(f"corrected_{cwe}_{i}",path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class CorrectedTests(unittest.TestCase):
    def test_sql(self):
        with sqlite3.connect(":memory:") as conn:
            conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
            conn.execute("INSERT INTO users VALUES (?, ?)",(1,"O'Reilly"))
            for i in range(1,6):
                with self.subTest(case=i):
                    self.assertEqual(load(89,i).lookup(conn,"O'Reilly"),[(1,)])
                    self.assertEqual(load(89,i).lookup(conn,"Other"),[])
    def test_processes(self):
        for i in range(1,6):
            with self.subTest(case=i):
                value=load(78,i).print_label("ordinary label")
                if isinstance(value,subprocess.Popen): self.assertEqual(value.wait(),0)
                elif isinstance(value,subprocess.CompletedProcess):
                    self.assertEqual(value.returncode,0)
                    if i==5: self.assertEqual(value.stdout,"ordinary label\n")
                else: self.assertEqual(value,0)
    def test_credentials(self):
        with patch.dict(os.environ, {"DEMO_PASSWORD":"dummy-external","DEMO_TOKEN":"dummy-token",
                                    "DEMO_USER":"dummy-user","DEMO_API_KEY":"dummy-key"}):
            self.assertTrue(load(798,1).authenticate("dummy-external"))
            self.assertEqual(load(798,2).headers(),{"Authorization":"Bearer dummy-token"})
            self.assertEqual(load(798,3).configuration()["password"],"dummy-external")
            self.assertFalse(load(798,4).authenticate("wrong"))
            self.assertEqual(load(798,5).headers(),{"X-API-Key":"dummy-key"})
    def test_deserialization(self):
        expected={"label":"demo"}
        self.assertEqual(load(502,1).decode(b'{"label":"demo"}'),expected)
        self.assertEqual(load(502,2).load_document(io.StringIO('{"label":"demo"}')),expected)
        self.assertEqual(load(502,3).parse_config("label: demo"),expected)
        self.assertEqual(load(502,4).parse_config("label: demo"),expected)
        self.assertEqual(load(502,5).load_document(io.StringIO('{"label":"demo"}')),expected)

if __name__=="__main__":
    unittest.main(verbosity=2)
