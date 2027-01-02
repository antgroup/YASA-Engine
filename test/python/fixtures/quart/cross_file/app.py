from quart import Quart
from routes import api_bp
from views import UserView

app = Quart(__name__)
app.register_blueprint(api_bp, url_prefix="/api/<tenant>")
app.add_url_rule("/users/<string:user_id>", view_func=UserView.as_view("user_view"))
