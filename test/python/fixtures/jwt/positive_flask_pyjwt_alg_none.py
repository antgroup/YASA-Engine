"""Static-config boundary fixture: case-insensitive 'none' in PyJWT algorithms list."""
import jwt
from flask import Flask, request

app = Flask(__name__)
SECRET = 'super-secret-key-at-least-32-bytes!'


@app.route('/auth-alg-none')
def handle_auth_alg_none():
    token = request.cookies.get('jwt')
    c1 = jwt.decode(token, SECRET, algorithms=['none'])
    c2 = jwt.decode(token, SECRET, algorithms=['HS256', 'NONE'])
    return str(c1) + str(c2)
