from gunicorn.glogging import Logger
from gunicorn.workers.sync import SyncWorker


class CustomWorker(SyncWorker):
    pass


class OldLogger(Logger):
    pass


class UnrelatedWorker(SyncWorker):
    pass
