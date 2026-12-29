from sanic import Sanic
from routes import bp
from views import AccountView

app = Sanic("cross_file_demo")
app.blueprint(bp)
app.add_route(AccountView.as_view(), "/account")
