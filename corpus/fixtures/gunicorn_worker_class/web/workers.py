from gunicorn.glogging import Logger
from gunicorn.workers.sync import SyncWorker


class TimeoutWorker(SyncWorker):
    def handle_request(self, listener, req, client, addr):
        client.settimeout(2.0)
        super().handle_request(listener, req, client, addr)


class QuietLogger(Logger):
    pass


class SpareWorker(SyncWorker):
    pass
