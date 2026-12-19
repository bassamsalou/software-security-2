import subprocess

def build_command(label):
    return ["printf", "%s\n", label]

def print_label(label):
    return subprocess.run(build_command(label), shell=False, capture_output=True, text=True, check=False)  # target
