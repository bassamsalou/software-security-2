import subprocess


def build_command(label: str):
    return "printf '%s' {}".format(label)


def print_label(label: str):
    return subprocess.check_output(build_command(label), shell=True, text=True)
