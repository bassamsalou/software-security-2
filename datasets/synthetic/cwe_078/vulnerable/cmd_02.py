import os


def print_label(label: str):
    command = f"printf '%s' {label}"
    with os.popen(command) as output:
        return output.read()
