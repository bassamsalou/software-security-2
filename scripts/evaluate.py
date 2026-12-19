"""Case-level evaluation. Keep every raw finding and its reason for inclusion/exclusion."""
import collections
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results"
RAW = OUT / "raw"
TOOLS = ("bandit", "semgrep")
# Semantic equivalents in the two tools' taxonomy. B603 is a manual review alert,
# B607 is partial executable path (not the planted input-to-shell weakness).
BANDIT_EQUIVALENCE = {
    "B105": 798, "B106": 798, "B107": 798,
    "B506": 502,
}
GENERAL_REVIEW_RULES = {"B603"}
# Manual comparison with the source: the temp-table INSERT is not the documented
# Calibre highlight-parameter flow, despite occurring inside the same function.
EXCLUDED_LOCATIONS = {
    ("bandit", "benchmark/real_world/CVE-2024-7009/src/calibre/db/fts/connect.py", 178):
        "Different temporary-table insertion; not the documented highlight-parameter flow."
}

def read_csv(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))

def write_csv(name, rows):
    if not rows:
        raise ValueError(f"No records to write: {name}")
    with (OUT/name).open("w", newline="", encoding="utf-8") as file:
        writer=csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

def clean_path(value):
    return value.replace("\\", "/").removeprefix("./")

def normalize(tool, item):
    if tool=="bandit":
        rule=item["test_id"]
        native=item.get("issue_cwe",{}).get("id")
        lines=item.get("line_range") or [item["line_number"]]
        return dict(path=clean_path(item["filename"]), start=min(lines), end=max(lines),
                    rule=rule, native_cwe=str(native), mapped={BANDIT_EQUIVALENCE.get(rule,native)},
                    message=item["issue_text"], severity=item["issue_severity"])
    extra=item["extra"]
    raw=extra.get("metadata",{}).get("cwe",[])
    mapped={int(x) for x in re.findall(r"CWE-(\d+)", str(raw))}
    return dict(path=clean_path(item["path"]), start=item["start"]["line"], end=item["end"]["line"],
                rule=item["check_id"], native_cwe=str(raw),mapped=mapped,
                message=extra["message"],severity=extra["severity"])

def valid_scan(cohort, tool, data, record, targets):
    """Do not treat failed or partially scanned runs as evidence of no detection."""
    if not record["valid_json"] or data.get("errors"):
        return False
    if tool=="bandit":
        if record["returncode"] not in (0,1):
            return False
        actual={clean_path(x) for x in data.get("metrics",{}) if x!="_totals"}
    else:
        if record["returncode"] != 0:
            return False
        actual={clean_path(x) for x in data.get("paths",{}).get("scanned",[])}
        if data.get("skipped_rules"):
            return False
    return set(targets)==actual

def metric_rows(rows, strict=False):
    summaries=[]
    for group_name,group in groups(rows):
        for tool in (*TOOLS,"union"):
            def classify(r):
                values=[r[t+"_strict" if strict else t] for t in TOOLS]
                if tool=="union":
                    return None if "ERROR" in values else int(any(v==1 for v in values))
                return r[tool+"_strict" if strict else tool] if r[tool+"_strict" if strict else tool]!="ERROR" else None
            # All reported comparisons are restricted to jointly evaluable cases.
            usable=[r for r in group if all(r[t]!="ERROR" for t in TOOLS)]
            pos=[r for r in usable if r["expected"]=="vulnerable"]
            neg=[r for r in usable if r["expected"]=="corrected"]
            tp=sum(classify(r)==1 for r in pos); fn=len(pos)-tp
            fp=sum(classify(r)==1 for r in neg); tn=len(neg)-fp
            rate=lambda a,b: round(100*a/b,2) if b else ""
            summaries.append(dict(group=group_name,tool=tool,TP=tp,FN=fn,FP=fp if neg else "",
                                  TN=tn if neg else "",recall_pct=rate(tp,tp+fn),
                                  precision_pct=rate(tp,tp+fp) if neg else "",
                                  fpr_pct=rate(fp,fp+tn) if neg else "",jointly_evaluated=len(usable),
                                  total_cases=len(group)))
    return summaries

def groups(rows):
    for cohort in ("synthetic","real_world"):
        g=[r for r in rows if r["benchmark"]==cohort]
        yield cohort,g
        for cwe in sorted({r["cwe"] for r in g},key=int):
            yield f"{cohort}_CWE-{cwe}",[r for r in g if r["cwe"]==cwe]
    real_cwes={r["cwe"] for r in rows if r["benchmark"]=="real_world"}
    yield "synthetic_matched_CWEs",[r for r in rows if r["benchmark"]=="synthetic" and r["cwe"] in real_cwes]

def main():
    truth=read_csv(ROOT/"metadata/synthetic_ground_truth.csv")+read_csv(ROOT/"metadata/real_ground_truth.csv")
    cases={}
    for r in truth:
        cases.setdefault(r["case_id"],r)
    case_metrics={cid:{t:None for t in TOOLS} for cid in cases}
    matched=collections.defaultdict(list)
    evidence=[]
    metadata=json.loads((RAW/"run_metadata.json").read_text())
    for cohort in ("synthetic","real_world"):
        cohort_truth=[r for r in truth if r["benchmark"]==cohort]
        for tool in TOOLS:
            data=json.loads((RAW/f"{cohort}_{tool}.json").read_text())
            record=next(x for x in metadata["scan_runs"] if x["tool"]==tool and x["cohort"]==cohort)
            ok=valid_scan(cohort,tool,data,record,metadata["targets"][cohort])
            for cid,r in cases.items():
                if r["benchmark"]==cohort:
                    case_metrics[cid][tool]=0 if ok else "ERROR"
            for index,item in enumerate(data["results"],1):
                f=normalize(tool,item)
                rows=[r for r in cohort_truth if r["path"]==f["path"]]
                case_id=rows[0]["case_id"] if rows else (f["path"].split("/")[2] if cohort=="real_world" else "")
                hits=[r for r in rows if f["start"]<=int(r["end_line"]) and f["end"]>=int(r["start_line"])]
                included=False
                override=EXCLUDED_LOCATIONS.get((tool,f["path"],f["start"]))
                if override:
                    reason=override
                elif tool=="bandit" and f["rule"] in {"B607","B403","B404"}:
                    reason="Import or partial executable-path alert, not the target weakness itself."
                elif not hits:
                    reason="Outside predefined target region."
                elif int(hits[0]["cwe"]) not in f["mapped"]:
                    reason="Different weakness classification."
                else:
                    included=True
                    reason="Target operation and equivalent weakness (review alert)." if f["rule"] in GENERAL_REVIEW_RULES else "Target region and equivalent security weakness."
                    matched[(case_id,tool)].append(f["rule"])
                    if ok:
                        case_metrics[case_id][tool]=1
                evidence.append(dict(benchmark=cohort,tool=tool,raw_index=index,case_id=case_id,path=f["path"],
                                     start=f["start"],end=f["end"],rule=f["rule"],native_cwe=f["native_cwe"],
                                     matched="yes" if included else "no",reason=reason,severity=f["severity"]))
    rows=[]
    for cid,r in sorted(cases.items()):
        row=dict(case_id=cid,benchmark=r["benchmark"],cwe=r["cwe"],expected=r["expected"])
        for t in TOOLS:
            row[t]=case_metrics[cid][t]
            row[t+"_rules"]=";".join(sorted(set(matched[(cid,t)])))
            row[t+"_strict"]="ERROR" if row[t]=="ERROR" else int(any(x not in GENERAL_REVIEW_RULES for x in matched[(cid,t)]))
        row["union"]="ERROR" if any(row[t]=="ERROR" for t in TOOLS) else int(any(row[t]==1 for t in TOOLS))
        rows.append(row)
    write_csv("finding_review.csv",evidence)
    write_csv("case_results.csv",rows)
    write_csv("metrics.csv",metric_rows(rows))
    write_csv("metrics_strict_review_sensitivity.csv",metric_rows(rows,strict=True))
    for row in metric_rows(rows):
        print(row)

if __name__=="__main__":
    main()
