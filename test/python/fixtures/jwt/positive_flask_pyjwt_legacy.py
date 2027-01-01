"""Static-config boundary fixture: legacy PyJWT 1.x verify=False (deprecated/ignored in PyJWT 2.15.1)."""
import jwt
from flask import Flask, request

app = Flask(__name__)


@app.route('/auth-legacy')
def handle_auth_legacy():
    token = request.args.get('token')
    claims = jwt.decode(token, verify=False)
    return str(claims)
