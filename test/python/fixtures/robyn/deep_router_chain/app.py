import os
from robyn import Robyn
from chain_a import leaf_router

app = Robyn(__file__)
app.include_router(leaf_router)


@app.get("/chain-root")
def root_handler(request):
    os.system(request.query_params.get("cmd"))
