class CsvReport:
    def rows(self):
        return ["csv"]


class XlsReport:
    def rows(self):
        return ["xls"]

    def never_called(self):
        return 0


def export(report):
    return report.rows()


print(export(CsvReport()), export(XlsReport()))
