import os

def print_label(label):
    return os.system("printf '%s\n' " + label)  # target
