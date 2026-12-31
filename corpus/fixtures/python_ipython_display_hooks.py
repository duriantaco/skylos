from IPython.display import display


class Invoice:
    def __init__(self, lines):
        self.lines = lines

    def _repr_html_(self):
        return "".join(self._cell(line) for line in self.lines)

    def _cell(self, line):
        return f"<td>{line}</td>"

    def _repr_total(self):
        return len(self.lines)


class Receipt:
    def _repr_png_(self):
        return b"unused"


def _repr_markdown_():
    return "not a method, so nothing displays it"


display(Invoice(["paper"]))
print(Receipt())
