import csv
from pathlib import Path
from collections import Counter

review = Path.home() / ".cache/pysastbench/review"
rows = []


def add(cve, project, cwe, path, ranges, cause, fix,
        role="sink", status="pending_review"):

    source_file = review / cve / "vulnerable" / path

    assert source_file.is_file(), source_file

    line_count = len(source_file.read_bytes().splitlines())

    for start, end in ranges:
        assert 1 <= start <= end <= line_count, (
            cve, path, start, end, line_count
        )

        rows.append({
            "case_id": cve,
            "dataset": "real_world",
            "project": project,
            "variant": "vulnerable",
            "file_path": path,
            "cwe": f"CWE-{cwe}",
            "classification": "vulnerable",
            "start_line": start,
            "end_line": end,
            "location_role": role,
            "root_cause": cause,
            "fix_summary": fix,
            "source": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "location_status": status,
            "reviewer_1": "pending",
            "reviewer_2": "pending",
        })


# CWE-502: Swift
add(
    "CVE-2012-4406", "Swift", 502,
    "swift/common/memcached.py",
    [(171, 171), (305, 305)],
    "Unsafe deserialization of cached pickle data",
    "JSON serialization and restricted optional unpickling"
)

# CWE-502: Odoo
add(
    "CVE-2017-10803", "Odoo", 502,
    "addons/anonymization/wizard/anonymize_wizard.py",
    [(270, 270)],
    "Unsafe deserialization of imported anonymization data",
    "Odoo-specific Pickle wrapper disables global resolution during unpickling",
    status="pending_review"
)

# CWE-78: Back In Time
add(
    "CVE-2017-16667", "Back In Time", 78,
    "qt4/plugins/notifyplugin.py",
    [(75, 77)],
    "Unsafe construction of shell command arguments",
    "Subprocess invocation using an argument list"
)

# CWE-89: Salt MySQL
add(
    "CVE-2019-1010259", "Salt", 89,
    "salt/modules/mysql.py",
    [(1480, 1495)],
    "Insecure SQL handling in password-change operation",
    "Revised SQL account update logic in the fixed release",
    role="candidate_region",
    status="needs_clarification"
)

# CWE-89: Tortoise ORM
for path, lines in [
    (
        "tortoise/backends/mysql/executor.py",
        [20, 24, 28, 36, 40, 44]
    ),
    (
        "tortoise/filters.py",
        [82, 86, 90, 98, 102, 106]
    )
]:
    add(
        "CVE-2020-11010", "Tortoise ORM", 89,
        path,
        [(line, line) for line in lines],
        "Insufficient escaping during SQL LIKE construction",
        "Revised quoting and escaping of filter values"
    )

# CWE-78: APKLeaks
add(
    "CVE-2021-21386", "APKLeaks", 78,
    "apkleaks/apkleaks.py",
    [(87, 88)],
    "Unescaped values interpolated into shell command",
    "Shell argument quoting"
)

# CWE-78: Salt snapper
add(
    "CVE-2021-31607", "Salt", 78,
    "salt/modules/snapper.py",
    [(564, 564)],
    "Filename interpolated into shell command",
    "Subprocess argument list without shell execution"
)

# CWE-502: ParlAI
for path, lines in [
    ("parlai/chat_service/utils/config.py", [39]),
    (
        "parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py",
        [456, 560]
    )
]:
    add(
        "CVE-2021-39207", "ParlAI", 502,
        path,
        [(line, line) for line in lines],
        "Unsafe YAML deserialization",
        "Safe YAML loading"
    )

# CWE-89: Django EXPLAIN
add(
    "CVE-2022-28347", "Django", 89,
    "django/db/backends/postgresql/operations.py",
    [(295, 303)],
    "Unvalidated SQL option names",
    "Allowlist-based validation of EXPLAIN options"
)

# CWE-89: Django Extract and Trunc
cause = "Missing validation of lookup_name or kind before SQL construction"
fix = "Validation of lookup names and kinds before backend SQL generation"

add(
    "CVE-2022-34265", "Django", 89,
    "django/db/models/functions/datetime.py",
    [(58, 70), (245, 249)],
    cause, fix,
    role="argument_flow"
)

for backend, ranges in [
    ("mysql", [(57, 57)]),
    ("oracle", [(93, 93)]),
    ("postgresql", [
        (59, 59), (64, 64), (96, 96), (100, 100)
    ]),
    ("sqlite3", [
        (77, 77), (91, 95), (98, 102),
        (122, 126), (129, 133), (136, 136)
    ])
]:
    add(
        "CVE-2022-34265", "Django", 89,
        f"django/db/backends/{backend}/operations.py",
        ranges,
        cause, fix
    )


destination = Path("ground_truth/real_world_ground_truth.csv")

with destination.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)

cases = {
    row["case_id"]: row["cwe"]
    for row in rows
}

assert len(cases) == 10

print("Ground truth draft created:", destination)
print("Unique CVE cases:", len(cases))
print("Location records:", len(rows))
print("Cases by CWE:", dict(Counter(cases.values())))
print("File and line range validation: PASSED")
print("Human review: PENDING")
