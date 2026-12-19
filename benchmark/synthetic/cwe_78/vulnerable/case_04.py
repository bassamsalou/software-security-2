import subprocess

def print_label(label):
    return subprocess.Popen("printf '%s\n' {}".format(label), shell=True)  # target
