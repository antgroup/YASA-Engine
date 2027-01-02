import os
from robyn import Robyn

app = Robyn(__file__)


@app.websocket("/live")
async def live_ws(websocket):
    text = await websocket.receive_text()
    os.system(text)
