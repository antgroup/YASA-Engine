import os
import pickle
import sqlite3
import requests
import yaml
import quart
from quart import Quart, request, request as req

app = Quart(__name__)


@app.route("/items/<string:item_id>")
async def get_item(item_id):
    q = request.args.get("q", "")
    os.system(q)
    return item_id


@app.post("/json")
async def post_json():
    payload = await request.get_json()
    eval(payload)
    return "ok"


@app.put("/json-prop")
async def put_json_prop():
    payload = await request.json
    os.popen(payload)
    return "ok"


@app.post("/form")
async def post_form():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id TEXT, name TEXT)")
    form_data = await request.form
    name = form_data.get("name", "")
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return "ok"


@app.post("/values")
async def post_values():
    vals = await request.values
    target = vals.get("file", "")
    open(target)
    return "ok"


@app.post("/data")
async def post_data():
    body = await request.get_data()
    pickle.loads(body)
    return "ok"


@app.post("/raw")
async def post_raw():
    raw = await request.data
    yaml.load(raw, Loader=yaml.Loader)
    return "ok"


@app.post("/files")
async def post_files():
    uploaded = (await request.files)["file"]
    open(uploaded.filename)
    return "ok"


@app.get("/meta/<path:subpath>")
async def get_meta(subpath):
    os.system(subpath)
    return subpath


@app.get("/va/<item>")
async def get_view_args(item):
    val = request.view_args.get("item", "")
    os.system(val)
    return item


@app.get("/url")
async def get_url():
    requests.get(request.url)
    return "ok"


@app.get("/fp")
async def get_full_path():
    requests.post("https://example.com" + request.full_path)
    return "ok"


@app.get("/alias")
async def get_alias():
    tok = req.cookies.get("sid", "")
    os.system(tok)
    return "ok"


@app.get("/qualified")
async def get_qualified():
    hdr = quart.request.headers.get("X-Cmd", "")
    os.system(hdr)
    return "ok"


@app.before_request
async def load_user():
    user = request.headers.get("X-User", "")
    os.system(user)
