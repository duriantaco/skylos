from typing import Annotated

from fastapi import Depends, Header, HTTPException


def require_user(x_user: str = Header()):
    if not x_user:
        raise HTTPException(status_code=401)
    return x_user


CurrentUser = Annotated[str, Depends(require_user)]
