from gunicorn.glogging import Logger
from gunicorn.workers.sync import SyncWorker


class LocalSyncWorker(SyncWorker):
    pass


class TextLogger(Logger):
    pass


class JsonLogger(Logger):
    pass


class LocalLogger(Logger):
    pass
