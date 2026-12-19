import subprocess


def print_label(label: str):
    result = subprocess.run(["printf", "%s", label], shell=False, capture_output=True, text=True, check=True)
    return result.stdout
