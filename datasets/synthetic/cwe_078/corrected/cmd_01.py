import subprocess


def print_label(label: str):
    command = ["printf", "%s", label]
    result = subprocess.run(command, shell=False, capture_output=True, text=True, check=True)
    return result.stdout
