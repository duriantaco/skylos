from fastapi import APIRouter

router = APIRouter()


def order_count():
    return 0


@router.get("/orders")
def list_orders():
    return {"total": order_count()}
