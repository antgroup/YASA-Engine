import pickle
import yaml
from fastapi import FastAPI, Request

app = FastAPI()


def deserialize_yaml(payload):
    return yaml.unsafe_load(payload)


@app.post("/upload")
async def upload(req: Request):
    raw = await req.body()
    pickle.loads(raw)
    deserialize_yaml(raw)
    return {"ok": True}
