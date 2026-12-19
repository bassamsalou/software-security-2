import subprocess

def print_label(label):
    return subprocess.Popen(["printf", "%s\n", label], shell=False)  # target
