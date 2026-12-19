import subprocess


def print_label(label: str):
    result = subprocess.run(["printf", "%s", label], shell=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    return result.stdout.removesuffix("\n")
