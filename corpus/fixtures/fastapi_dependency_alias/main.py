from fastapi import FastAPI

from deps import CurrentUser

app = FastAPI()


@app.put("/items/{item_id}")
def update_item(item_id: int, current_user: CurrentUser, unused_flag: bool = False):
    return {"id": item_id}
