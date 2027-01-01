worker_class = {"custom": "app.workers.CustomWorker", "default": "sync"}["default"]
logger_class = "app.workers.OldLogger"
logger_class = "gunicorn.glogging.Logger"
