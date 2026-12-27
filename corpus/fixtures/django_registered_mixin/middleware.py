from django.utils.deprecation import MiddlewareMixin as Middleware


def request_value():
    return True


class Base(Middleware):
    pass


class Active(Base):
    def process_request(self, request):
        request.checked = request_value()

    def process_response(self, request, response):
        return response


class Bypass(Base):
    def __call__(self, request):
        return self.get_response(request)

    def process_request(self, request):
        return None


class Unlisted(Base):
    def process_request(self, request):
        return None


class Deferred(Base):
    async def process_request(self, request):
        return None

    def process_response(self, request, response):
        yield response
