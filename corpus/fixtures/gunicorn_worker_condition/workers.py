from gunicorn.glogging import Logger
from gunicorn.workers.sync import SyncWorker


class CustomWorker(SyncWorker):
    pass


class LocalSyncWorker(SyncWorker):
    pass


class TextLogger(Logger):
    pass


class JsonLogger(Logger):
    pass
