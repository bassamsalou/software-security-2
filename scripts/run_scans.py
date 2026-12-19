"""Run genuine SAST scans on the benchmark, retaining unmodified JSON and stderr."""
import csv
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "config/semgrep-python.yml"
OUT = ROOT / "results/raw"
PINNED_HASH = "fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76"

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    if not RULES.exists() or sha256(RULES) != PINNED_HASH:
        raise SystemExit("Missing or changed rule snapshot. Run scripts/prepare_inputs.py; verify the hash.")
    if not all(shutil.which(x) for x in ("bandit", "semgrep")):
        raise SystemExit("Install the requirements in your active environment.")
    OUT.mkdir(parents=True, exist_ok=True)
    metadata = {"python": sys.version, "platform": platform.platform(),
                "semgrep_rules_sha256": sha256(RULES), "scan_runs": []}
    for tool in ("bandit", "semgrep"):
        v = subprocess.run([tool, "--version"], capture_output=True, text=True, cwd=ROOT, timeout=30)
        metadata[tool] = v.stdout.strip()
        if v.returncode:
            raise SystemExit(f"{tool} --version failed: {v.stderr}")
    for cohort in ("synthetic", "real_world"):
        truth_path = ROOT / "metadata" / ("synthetic_ground_truth.csv" if cohort=="synthetic" else "real_ground_truth.csv")
        with truth_path.open(newline="", encoding="utf-8") as f:
            truth = list(csv.DictReader(f))
        # Include every designated source file, including surrounding file context.
        targets = sorted(str(p.relative_to(ROOT)) for p in (ROOT/"benchmark"/cohort).rglob("*.py"))
        if not targets:
            raise SystemExit(f"No targets for {cohort}")
        for row in truth:
            file = ROOT / row["path"]
            if not file.is_file() or sha256(file) != row["sha256"]:
                raise SystemExit(f"Ground-truth file missing or changed: {file}")
        metadata.setdefault("targets", {})[cohort] = {p:sha256(ROOT/p) for p in targets}
        commands = {
            "bandit": ["bandit", "-f", "json", "--ignore-nosec", *targets],
            "semgrep": ["semgrep", "scan", "--config", str(RULES.relative_to(ROOT)), "--json",
                        "--metrics", "off", "--disable-version-check", "--disable-nosem",
                        "--no-git-ignore", "--no-rewrite-rule-ids", "--max-target-bytes", "0", *targets],
        }
        for tool, cmd in commands.items():
            dest=OUT/f"{cohort}_{tool}.json"
            start=time.monotonic()
            try:
                res = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
                dest.write_bytes(res.stdout)
                (OUT/f"{cohort}_{tool}.stderr.txt").write_bytes(res.stderr)
                record={"cohort":cohort,"tool":tool,"command":cmd,"returncode":res.returncode,
                        "seconds":round(time.monotonic()-start,3),"target_count":len(targets)}
                try:
                    parsed=json.loads(res.stdout)
                    record["valid_json"]=isinstance(parsed,dict)
                    record["findings"]=len(parsed.get("results",[]))
                    record["errors"]=len(parsed.get("errors",[]))
                except (ValueError,TypeError):
                    record["valid_json"]=False
            except subprocess.TimeoutExpired as e:
                dest.write_bytes(e.stdout or b"")
                (OUT/f"{cohort}_{tool}.stderr.txt").write_bytes(e.stderr or b"")
                record={"cohort":cohort,"tool":tool,"command":cmd,"returncode":None,"valid_json":False,"error":"timeout"}
            metadata["scan_runs"].append(record)
            print(record["cohort"],record["tool"],"exit",record["returncode"],"findings",record.get("findings"),"errors",record.get("errors"),flush=True)
            (OUT/"run_metadata.json").write_text(json.dumps(metadata,indent=2)+"\n")
    print("Raw evidence saved:", OUT)

if __name__=="__main__":
    main()
