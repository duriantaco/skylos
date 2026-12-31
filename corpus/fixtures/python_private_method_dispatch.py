class Source:
    def _read(self):
        return ["original"]


class Reader(Source):
    def run(self):
        return self._read()


class CachedReader(Reader):
    def _read(self):
        return ["cached"]


class Remote:
    def _read(self):
        return ["remote"]


class OfflineReader(Remote):
    def __init__(self):
        self.use_cache()

    def use_cache(self):
        self.__fetch = lambda: ["local"]

    def __fetch(self):
        return self._read()

    def run(self):
        return self.__fetch()


print(CachedReader().run(), OfflineReader().run())
