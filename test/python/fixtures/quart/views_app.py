import os
from quart import Quart, request
from quart.views import MethodView

app = Quart(__name__)


class ItemView(MethodView):
    async def get(self, item_id):
        os.system(item_id)
        return item_id

    async def post(self, item_id):
        payload = await request.get_json()
        eval(payload)
        return item_id


app.add_url_rule("/view/<string:item_id>", view_func=ItemView.as_view("item_view"))
