from django import forms


class _TrimmedField(forms.CharField):
    def to_python(self, value):
        return super().to_python(value)[:16]


def _trimmed_label():
    return "firmware"


class ReportForm(forms.Form):
    firmware = _TrimmedField()
    heading = _trimmed_label()


def report(request):
    return ReportForm(request.POST).is_valid()


print(report)
