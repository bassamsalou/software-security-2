import subprocess

def print_label(label):
    return subprocess.run(f"printf '%s\n' {label}", shell=True, check=False)  # target
