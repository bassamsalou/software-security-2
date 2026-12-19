
# Bandit and Semgrep: Python SAST Study

This project was developed for Software Security, Assignment 2, at Aarhus University. It evaluates and compares the vulnerability detection capabilities of Bandit and Semgrep using synthetic and real-world Python vulnerabilities.

## Project Structure

- `benchmark/` – Synthetic benchmark and real-world vulnerability cases.
- `metadata/` – Ground truth, vulnerability classifications and source provenance.
- `config/` – Semgrep rule inventory and configuration.
- `scripts/` – Input preparation, functional testing, scanning and evaluation.
- `results/` – Raw scan outputs, case classifications and evaluation metrics.
- `docs/` – Experimental protocol and supporting documentation.

## Requirements

- Linux or Windows Subsystem for Linux (WSL2)
- Python 3.12
- Bandit 1.8.0
- Semgrep 1.101.0

## Installation

Create and activate a virtual Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the Experiment

Prepare and verify the benchmark inputs:

```bash
python scripts/prepare_inputs.py
```

Run the functional tests on the corrected implementations:

```bash
python scripts/test_corrected.py
```

Perform the static security scans:

```bash
python scripts/run_scans.py
```

Classify the findings and calculate the evaluation metrics:

```bash
python scripts/evaluate.py
```

## Benchmark

The benchmark consists of 50 cases:

- 20 vulnerable synthetic implementations.
- 20 corrected synthetic implementations.
- 10 documented real-world vulnerabilities.

The evaluated vulnerability categories are CWE-78, CWE-89, CWE-502 and CWE-798.

Real-world source files are retrieved from their original repositories and verified using recorded SHA-256 hashes. The Semgrep rule configuration is also verified to ensure consistent experimental conditions.

## Results

The evaluation measures recall, precision and false-positive rate for Bandit, Semgrep and their combined findings.

| Tool | Synthetic Recall | Real-world Recall |
|---|---:|---:|
| Bandit | 85% | 80% |
| Semgrep | 30% | 0% |
| Combined | 90% | 80% |

Detailed results are available in:

- `results/raw/`
- `results/case_results.csv`
- `results/metrics.csv`
- `results/finding_review.csv`
- `results/metrics_strict_review_sensitivity.csv`

## Reproducibility

The experimental configuration uses fixed tool versions, verified source files and recorded detection rules. Scan commands, execution metadata and raw outputs are preserved to support reproducibility.

The experiments were reproduced on Linux and WSL2 with identical case classifications and evaluation metrics.

## Safety

The benchmark contains intentionally vulnerable code intended exclusively for static security analysis. Vulnerable implementations and real-world source files must not be deployed or executed.

## References

- Bandit: https://github.com/PyCQA/bandit
- Semgrep: https://github.com/semgrep/semgrep
- PySASTBench: https://github.com/Victor725/PySASTBench
