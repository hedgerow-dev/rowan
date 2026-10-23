import subprocess

from base import Fetcher


class ShellFetcher(Fetcher):
    def fetch(self, url):
        return subprocess.run(url, shell=True)


class LoggedShell(ShellFetcher):
    def fetch(self, url):
        print(url)
        return super().fetch(url)


class Batch(Fetcher):
    def all(self, urls):
        return [self.fetch(u) for u in urls]
