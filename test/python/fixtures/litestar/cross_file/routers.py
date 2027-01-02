from litestar import Router
from controllers import UserController

users_router = Router(path="/users", route_handlers=[UserController])
