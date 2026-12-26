from celery import Celery as Application

app = Application("worker")
scheduler = Application("clock")
