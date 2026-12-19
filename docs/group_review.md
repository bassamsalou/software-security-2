# Group verification checklist

Complete this before submitting. These are outstanding group actions, not claims about completed work.

- [ ] Member 1: check 40 synthetic files and target lines in synthetic_ground_truth.csv.
- [ ] Member 2: independently check the expected classes and corrected implementations.
- [ ] Check the 10 CVE/advisory/version mappings and 15 target regions, including the narrower patch-based LiteLLM and ParlAI selection and IPython version discrepancy.
- [ ] Review case_results.csv and finding_review.csv against raw JSON, especially:
  - B506 taxonomy mapping (CWE-20 vs target CWE-502)
  - B105/B107 taxonomy mapping (CWE-259 vs CWE-798)
  - B603 on corrected subprocess examples and Cookiecutter: generic review alert vs confirmed vulnerability
  - Calibre B608 at query construction vs unrelated temporary-table statement
- [ ] Agree whether any classification changes are needed. Record the reason and regenerate metrics if so.
- [ ] Confirm the assigned roles and whether any instructor feedback was received.
- [ ] Re-read the report personally, understand it, verify references and accurately describe AI use.

Reviewer A: __________________  Date: __________
Reviewer B: __________________  Date: __________
Changes / disagreements: ______________________________________________
