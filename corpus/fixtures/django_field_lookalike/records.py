from django import forms


class _TrimmedField(forms.CharField):
    pass


class _LabelField(forms.CharField):
    def __new__(cls):
        return "plain text"


def _TextField():
    return "plain text"


class ReportForm(forms.Form):
    firmware = _TrimmedField()
    heading = _TextField()
    caption = _LabelField()


class Record(object):
    stale = _TextField()
    unregistered = _TrimmedField()


print(Record(), ReportForm({}).is_valid())
