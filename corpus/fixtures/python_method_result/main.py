class Base:
    pass


class Client(Base):
    def dates(self):
        return [1]

    def splitlines(self):
        return []

    def never_called(self):
        return 0


def run(client):
    dates = client.dates()
    text = "first\nsecond"
    splitlines = text.splitlines()
    return dates, splitlines


print(run(Client()))
