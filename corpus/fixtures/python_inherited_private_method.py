class CsvSource:
    def _read(self):
        return ["row"]


class ApiSource:
    def _read(self):
        return ["page"]

    def retry_count(self):
        return 0


class CsvImport(CsvSource):
    def run(self):
        return self._read()


class ApiImport(ApiSource):
    def run(self):
        return self._read()


print(CsvImport().run(), ApiImport().run())
