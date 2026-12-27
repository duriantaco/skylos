from celery import Celery

app = Celery("initial")
app = None
fallback = Celery("fallback")
