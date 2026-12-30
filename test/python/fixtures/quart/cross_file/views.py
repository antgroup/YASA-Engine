import os
from quart.views import MethodView


class UserView(MethodView):
    async def delete(self, user_id):
        os.system(user_id)
        return "deleted"
