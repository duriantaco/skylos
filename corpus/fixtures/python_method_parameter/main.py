class Csv:
    def rows(self):
        return ["csv"]


class Xls:
    def rows(self):
        return ["xls"]

    def never_called(self):
        return 0


def export(source):
    return source.rows()


print(export(Csv()), export(Xls()))
