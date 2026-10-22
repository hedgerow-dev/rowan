import os


def tag(label, name):
    os.system("logger " + name)  # expect: http_input
    return label


def run(cmd):
    os.system(cmd)
