from django.http import HttpResponse


class ErrorMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        return HttpResponse("handled", status=500)

    def process_request(self, request):
        return None


class FilteredMiddleware(ErrorMiddleware):
    def process_view(self, request, view_func, view_args, view_kwargs):
        return None


class RemovedMiddleware(ErrorMiddleware):
    def process_template_response(self, request, response):
        return response


class UnregisteredMiddleware:
    def process_view(self, request, view_func, view_args, view_kwargs):
        return None
