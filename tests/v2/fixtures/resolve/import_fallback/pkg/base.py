import subprocess


class Client:
    def __init__(self, url):
        subprocess.run(url, shell=True)
