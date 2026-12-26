from celery import Celery

spare = Celery("backup")
app = Celery("queueing")
