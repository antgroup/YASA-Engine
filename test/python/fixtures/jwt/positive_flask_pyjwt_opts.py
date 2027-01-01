"""Static-config boundary fixture: PyJWT 2.x options['verify_signature']=False."""
import jwt
from flask import Flask, request

app = Flask(__name__)
SECRET = 'super-secret-key-at-least-32-bytes!'


@app.route('/auth-opts')
def handle_auth_opts():
    token = request.headers.get('Authorization')
    claims = jwt.decode(token, SECRET, algorithms=['HS256'], options={'verify_signature': False})
    return str(claims)
