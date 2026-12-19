import ast
import csv
import re
from collections import Counter
from pathlib import Path

root = Path("datasets/synthetic")

with open("ground_truth/synthetic_ground_truth.csv", newline="") as f:
    rows = list(csv.DictReader(f))

assert len(rows) == 40, "Expected 40 ground truth records"

files = set(root.rglob("*.py"))
registered = set()

distribution = Counter()
pairs = {}

for row in rows:
    file = Path(row["file_path"].replace("\\", "/"))

    assert file.is_file(), f"Missing file: {file}"
    assert file not in registered, f"Duplicate file: {file}"

    registered.add(file)

    source = file.read_text(encoding="utf-8-sig")
    ast.parse(source, filename=str(file))

    lines = source.splitlines()

    start = int(row["start_line"])
    end = int(row["end_line"])

    assert 1 <= start <= end <= len(lines), file

    cwe_folder, variant, *name = file.relative_to(root).parts

    cwe = int(re.search(r"\d+", row["cwe"]).group())
    assert cwe == int(cwe_folder.split("_")[1]), file

    label = row["classification"].lower().strip().replace("-", "_")

    if variant == "vulnerable":
        assert label == "vulnerable", file
    else:
        assert variant == "corrected", file
        assert label in {
            "corrected", "safe", "non_vulnerable", "not_vulnerable"
        }, file

    distribution[(cwe, variant)] += 1

    key = (cwe_folder, "/".join(name))
    pairs.setdefault(key, set()).add(variant)

assert registered == files, "Dataset and ground truth differ"
assert len(pairs) == 20
assert all(v == {"vulnerable", "corrected"} for v in pairs.values())

for cwe in [78, 89, 502, 798]:
    for variant in ["vulnerable", "corrected"]:
        assert distribution[(cwe, variant)] == 5

print("Ground truth records:", len(rows))
print("Python files:", len(files))
print("Matched pairs:", len(pairs))

for (cwe, variant), count in sorted(distribution.items()):
    print(f"CWE-{cwe} | {variant}: {count}")

print("Syntax validation: PASSED")
print("File and line range validation: PASSED")
print("Pair and distribution validation: PASSED")
print("Human semantic review: PENDING")
