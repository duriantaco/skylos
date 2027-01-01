from fastapi import APIRouter

router = APIRouter()


def summary():
    return {"ok": True}


@router.get("/admin")
def panel():
    return summary()
