import os
from robyn import (
    Robyn,
    Request,
)

app = Robyn(__file__)


@app.get("/unicode/:参数")
def 中文入口(
    request: (
        Request
    ),
    参数: str,
):
    os.system(参数)
