class Primary:
    def rows(self):
        return ["first"]


class Secondary:
    def rows(self):
        return ["second"]


def collect(*, source):
    return source.rows()
