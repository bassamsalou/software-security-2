
pipeline {
    agent { label 'ubuntu' }

    options {
        skipDefaultCheckout()
        disableConcurrentBuilds()
        timestamps()
    }

    stages {
        stage('Checkout') {
            steps {
                deleteDir()
                checkout scm
                sh 'rm -rf results'
            }
        }

        stage('Environment Setup') {
            steps {
                sh '''
                    export PATH="$HOME/.local/bin:$PATH"

                    python3.12 --version
                    python3.12 -m venv .venv
                    . .venv/bin/activate

                    pip install -r requirements.txt

                    bandit --version
                    semgrep --version
                '''
            }
        }

        stage('Prepare Benchmark') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python scripts/prepare_inputs.py
                '''
            }
        }

        stage('Functional Tests') {
            steps {
                sh '''
                    . .venv/bin/activate
                    mkdir -p results

                    if python scripts/test_corrected.py > results/corrected_functional_tests.txt 2>&1; then
                        cat results/corrected_functional_tests.txt
                    else
                        cat results/corrected_functional_tests.txt
                        exit 1
                    fi
                '''
            }
        }

        stage('Security Scanning') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python scripts/run_scans.py
                '''
            }
        }

        stage('Evaluate Results') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python scripts/evaluate.py
                    cat results/metrics.csv
                '''
            }
        }

        stage('Validate Experiment') {
            steps {
                sh '''
                    . .venv/bin/activate

                    python - <<'PY'
import csv

with open("results/case_results.csv") as f:
    rows = list(csv.DictReader(f))

assert len(rows) == 50, "Expected 50 benchmark cases"

for row in rows:
    assert row["bandit"] != "ERROR", row["case_id"]
    assert row["semgrep"] != "ERROR", row["case_id"]

print("All 50 benchmark cases successfully evaluated.")
PY
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'results/**/*',
                             fingerprint: true,
                             allowEmptyArchive: true
        }

        success {
            echo 'SAST experiment completed successfully.'
        }

        failure {
            echo 'Experiment failed. Review console output.'
        }
    }
}
