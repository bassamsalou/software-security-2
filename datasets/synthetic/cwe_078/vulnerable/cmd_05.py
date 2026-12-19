import subprocess


def print_label(label: str):
    command = "printf '%s' {}".format(label)
    return subprocess.getoutput(command)
