import subprocess

def print_label(label):
    return subprocess.run(["printf", "%s\n", label], shell=False, check=False).returncode  # target
