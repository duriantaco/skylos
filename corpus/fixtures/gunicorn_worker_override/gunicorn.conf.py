from os import getenv

threads = 2
worker_class = "workers.LocalSyncWorker"
if getenv("LOG_FORMAT") == "json":
    logger_class = "workers.JsonLogger"
else:
    logger_class = "workers.TextLogger"


def on_starting(server):
    logger_class = "workers.LocalLogger"
    server.log.info(logger_class)
