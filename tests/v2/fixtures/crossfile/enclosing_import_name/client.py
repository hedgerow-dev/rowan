import os


class Client:
    def request(self, url):
        os.system("curl " + url)  # expect: http_input
