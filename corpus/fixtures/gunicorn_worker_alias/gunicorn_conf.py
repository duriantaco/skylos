DEFAULT_WORKER = "workers.TimedWorker"
worker_class: str = DEFAULT_WORKER
logger_class = {"basic": "workers.BasicLogger", "verbose": "workers.VerboseLogger"}[
    "basic"
]
