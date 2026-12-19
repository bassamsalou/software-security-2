import csv
import difflib
import zipfile
from pathlib import Path

cache = Path.home() / ".cache/pysastbench/selected_cases"
review = Path.home() / ".cache/pysastbench/review"

with open("documentation/real_world_candidates.csv", newline="") as f:
    candidates = {
        row["cve_id"]: row for row in csv.DictReader(f)
    }

with open("documentation/real_world_archive_manifest.csv", newline="") as f:
    manifest = list(csv.DictReader(f))

cases = {}

for row in manifest:
    cve = row["cve_id"]
    name = Path(row["archive_member"]).name

    variant = "vulnerable" if name.endswith("-vul.zip") else "corrected"
    cases.setdefault(cve, {})[variant] = cache / cve / name


def read_target(archive, target):
    with zipfile.ZipFile(archive) as z:
        matches = [
            name for name in z.namelist()
            if name == target or name.endswith("/" + target)
        ]

        if len(matches) != 1:
            raise ValueError(f"{target}: {len(matches)} matches")

        return z.read(matches[0])


count = 0

for cve, archives in cases.items():
    print(f"\n===== {cve} =====")

    locations = candidates[cve]["vulnerability_location"]

    targets = sorted({
        item.strip().split(":", 1)[0].strip()
        for item in locations.split(";")
        if item.strip()
    })

    with open(
        "documentation/real_world_location_adjustments.csv",
        newline=""
    ) as f:
        additional = [
            row["additional_path"]
            for row in csv.DictReader(f)
            if row["cve_id"] == cve
        ]

    targets = sorted(set(targets + additional))

    for target in targets:
        vulnerable = read_target(archives["vulnerable"], target)
        corrected = read_target(archives["corrected"], target)

        for variant, content in [
            ("vulnerable", vulnerable),
            ("corrected", corrected)
        ]:
            destination = review / cve / variant / target
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)

        patch = b"".join(difflib.diff_bytes(
            difflib.unified_diff,
            vulnerable.splitlines(keepends=True),
            corrected.splitlines(keepends=True),
            fromfile=f"vulnerable/{target}".encode(),
            tofile=f"corrected/{target}".encode()
        ))

        diff_path = review / cve / "diffs" / (target + ".diff")
        diff_path.parent.mkdir(parents=True, exist_ok=True)
        diff_path.write_bytes(patch)

        print(f"Target: {target}")
        print(f"Changed: {vulnerable != corrected}")

        count += 1

print(f"\nCVEs inspected: {len(cases)}")
print(f"File pairs inspected: {count}")
print(f"Review directory: {review}")
