class RequestMethods:
    def urlopen(self, url):
        raise NotImplementedError

    def send(self, url):
        return self.urlopen(url)


class Recorder(RequestMethods):
    def note(self, url):
        return url
