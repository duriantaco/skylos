import typing

from django import forms


class _TrimmedField(forms.CharField):
    pass


@typing.final
class _CodeField(forms.CharField):
    pass


def final(cls):
    return str


@final
class _LabelField(forms.CharField):
    pass


_Choice = _TrimmedField


def make_form():
    class ReportForm(forms.Form):
        firmware = _TrimmedField()
        code = _CodeField()
        label = _LabelField()
        stale = _Choice()

    return ReportForm


_Choice = str
print(make_form()({}).is_valid())
