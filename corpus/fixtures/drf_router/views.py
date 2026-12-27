from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response


def is_known(device):
    return device == "a"


def never_called():
    return 0


class DeviceViewSet(viewsets.GenericViewSet):
    @action(detail=False, methods=["post"])
    def start(self, request):
        return Response(is_known(request.data["device"]))
