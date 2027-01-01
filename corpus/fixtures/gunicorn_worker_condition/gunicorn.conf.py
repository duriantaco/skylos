MODE = "sync"
threads = "2"
worker_class = "workers.CustomWorker" if MODE == "custom" else "workers.LocalSyncWorker"
if MODE == "sync":
    logger_class = "workers.TextLogger"
else:
    logger_class = "workers.JsonLogger"
