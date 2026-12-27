from celery import Celery

from . import jobs as celery

__all__ = ["celery"]

backup = Celery("backup")
