from django.forms import CharField as Text


class BaseText(Text):
    pass


class _ShortText(BaseText):
    pass
