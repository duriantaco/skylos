from django.urls import path


def broken(request):
    raise ValueError("broken")


urlpatterns = [path("broken/", broken)]
