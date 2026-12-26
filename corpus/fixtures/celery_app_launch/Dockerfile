FROM python:3.12
ENTRYPOINT ["python", "-m", "celery"]
CMD ["--app=clock:scheduler", "beat"]
