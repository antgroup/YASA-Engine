import os
from typing import Generic, TypeVar
import blacksheep as bs
from blacksheep import Application, FromQuery, FromQuery as FQ

T = TypeVar("T")


class FakeQuery(Generic[T]):
    def __init__(self, value: T):
        self.value = value


class ModelsNamespace:
    FromQuery = FakeQuery


models = ModelsNamespace()
app = Application()


@app.router.get("/qual-bs")
async def qual_bs_binder(q: bs.FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-models")
async def qual_models_fake(q: models.FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-spaced-models")
async def qual_spaced_models_fake(q: models . FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-alias")
async def qual_alias_fq(q: FQ[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-bare")
async def qual_bare_fq(q: FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-cjk-fn")
async def 查询接口(q: bs.FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/qual-cjk-param")
async def 中文参数接口(参数: str, q: bs.FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}
