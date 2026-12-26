import celery

primary = celery.Celery("mail")
reserve = celery.Celery("backup")
