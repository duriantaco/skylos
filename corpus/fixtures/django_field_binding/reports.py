from django.forms import Form as BaseForm

from fields import _ShortText as _CodeField


def label():
    return "code"


class BaseReport(BaseForm):
    pass


class ReportForm(BaseReport):
    code = _CodeField()
    title = _CodeField()
    title = label()
    _CodeField = label
    description = _CodeField()


print(ReportForm({}).is_valid())
