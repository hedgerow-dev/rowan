class Fetcher:
    def fetch(self, url):
        raise NotImplementedError

    def get(self, url):
        return self.fetch(url)


class Plain(Fetcher):
    def other(self):
        return 1


class Lone:
    def run(self, x):
        return x
