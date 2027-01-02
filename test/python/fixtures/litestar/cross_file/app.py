from litestar import Litestar
from routers import users_router

app = Litestar(route_handlers=[users_router])
