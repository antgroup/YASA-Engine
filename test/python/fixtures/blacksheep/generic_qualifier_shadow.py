import os
from typing import Generic, TypeVar
from blacksheep import Application

T = TypeVar("T")


class FromQuery(Generic[T]):
    def __init__(self, value: T):
        self.value = value


app = Application()


@app.router.get("/local-fq")
async def local_fq_shadow(q: FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}
