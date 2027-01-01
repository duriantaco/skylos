from gunicorn.glogging import Logger
from gunicorn.workers.sync import SyncWorker


class TimedWorker(SyncWorker):
    pass


class BasicLogger(Logger):
    pass


class VerboseLogger(Logger):
    pass
