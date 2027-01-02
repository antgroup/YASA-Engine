import os
from robyn import Robyn, Request

app = Robyn(__file__)


@app.get("/shadowed-pkg")
def shadowed_pkg_handler(request: Request):
    os.system(request.query_params.get("cmd"))
