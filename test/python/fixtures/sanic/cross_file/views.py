import os
from sanic.views import HTTPMethodView


class AccountView(HTTPMethodView):
    async def delete(self, request):
        os.popen(request.query_string)
        return "ok"
