from celery import Celery

celery = Celery("reserve")
app = Celery("active")
