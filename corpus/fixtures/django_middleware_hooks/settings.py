SECRET_KEY = "test"
ROOT_URLCONF = "urls"
INSTALLED_APPS = ["django.contrib.contenttypes"]
MIDDLEWARE = ["middleware.ErrorMiddleware", "middleware.FilteredMiddleware"]
MIDDLEWARE = [path for path in MIDDLEWARE if path != "middleware.FilteredMiddleware"]
MIDDLEWARE.append("middleware.RemovedMiddleware")
MIDDLEWARE.remove("middleware.RemovedMiddleware")
