class Csv:
    def rows(self):
        return ["csv"]


class Xls:
    def rows(self):
        return ["xls"]

    def never_called(self):
        return 0


def export(source, mode):
    if mode in ("export", "preview"):
        return source.rows()
    return []


export(Csv(), "skip")
export(Xls(), "export")
