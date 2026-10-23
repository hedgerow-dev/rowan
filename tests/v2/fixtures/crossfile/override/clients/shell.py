import os

from clients.base import RequestMethods


class ShellManager(RequestMethods):
    def urlopen(self, url):
        os.system("curl " + url)  # expect: http_input
