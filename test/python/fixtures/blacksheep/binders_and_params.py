import os
import pickle
import sqlite3
import blacksheep as bs
from blacksheep import (
    Application,
    FromBytes,
    FromCookie,
    FromForm,
    FromHeader,
    FromJSON,
    FromQuery,
    FromQuery as FQ,
    FromText,
    Request as Req,
)

app = Application()
conn = sqlite3.connect(":memory:")
cursor = conn.cursor()


@app.router.get("/bq")
async def bind_query(q: FromQuery[str]):
    os.system(q.value)
    return {"q": q.value}


@app.router.get("/bh")
async def bind_header(h: FromHeader[str]):
    eval(h.value)
    return {"h": h.value}


@app.router.post("/bj")
async def bind_json(j: FromJSON[dict]):
    cmd = str(j.value.get("cmd", ""))
    os.system(cmd)
    return {"ok": True}


@app.router.get("/bc")
async def bind_cookie(c: FromCookie[str]):
    open(c.value, "r")
    return {"ok": True}


@app.router.post("/bf")
async def bind_form(f: FromForm[dict]):
    sql = str(f.value.get("sql", ""))
    cursor.execute(sql)
    return {"ok": True}


@app.router.post("/bb")
async def bind_bytes(b: FromBytes):
    pickle.loads(b.value)
    return {"ok": True}


@app.router.post("/bt")
async def bind_text(t: FromText):
    eval(t.value)
    return {"ok": True}


@app.router.get("/bd")
async def bind_direct(q: FromQuery[str]):
    os.system(str(q))
    return {"ok": True}


@bs.get("/bqual")
async def bind_qualified(q: bs.FromQuery[str], req: bs.Request):
    os.system(q.value)
    eval(req.query["k"][0])
    return {"ok": True}


@app.router.get("/balias")
async def bind_alias(q: FQ[str], r: Req):
    os.system(q.value)
    eval(r.query["a"][0])
    return {"ok": True}


@app.router.get("/users/{int:uid}")
async def typed_route(uid: int):
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
    return {"uid": uid}
