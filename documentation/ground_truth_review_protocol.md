# Ground Truth Review Protocol

## Scope

- 40 synthetic Python files across four CWE categories.
- 10 provisionally selected real-world CVE cases.
- 37 provisional real-world vulnerability location records.

## Independent Review

Both group members must independently inspect the ground
truth before examining the main SAST results.

For each synthetic file, verify:

1. Correct CWE classification.
2. Vulnerable or corrected classification.
3. Accurate source location.
4. Root cause and justification.
5. Correspondence with the matched file.

For each real-world CVE, verify:

1. Project identity and source snapshot.
2. CVE and CWE classification.
3. Relevant vulnerability locations.
4. Root cause and fixed-version changes.
5. Eligibility for the final evaluation.

## Disagreements

Document disagreements and resolve them jointly using
source code, security advisories and patch evidence.

Unresolved cases must not be silently treated as confirmed.

## Approval

Record reviewer identities and approval dates only after
the reviews have actually been completed.

Freeze the approved ground truth before running the
main Bandit and Semgrep experiments.

Multiple locations belonging to the same real-world CVE
count as one case for case-level recall.

Functional tests and structural validation do not replace
independent semantic review.

Do not rerun CSV generation scripts after manual approval
without preserving the approved records.
