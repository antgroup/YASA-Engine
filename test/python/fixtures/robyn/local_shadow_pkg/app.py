import os
from robyn import Robyn, Request

app = Robyn(__file__)


@app.get("/shadowed")
def shadowed_handler(request: Request):
    os.system(request.query_params.get("cmd"))
