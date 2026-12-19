import subprocess

def print_label(label):
    return subprocess.call(["printf", "%s\n", label], shell=False)  # target
