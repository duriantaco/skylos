from fastapi import FastAPI

import admin
import orders
import products


def create_app():
    app = FastAPI()
    for module in (orders, products):
        app.include_router(module.router)
    return app


app = create_app()
