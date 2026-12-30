import falcon
from resources import UserResource
from middleware import AuditMiddleware

app = falcon.App(middleware=[AuditMiddleware()])
app.add_route("/users/{user_id}", UserResource())
