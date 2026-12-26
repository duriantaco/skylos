from celery import Celery
from proj import celery as worker
from settings import active

spare = Celery("spare")
