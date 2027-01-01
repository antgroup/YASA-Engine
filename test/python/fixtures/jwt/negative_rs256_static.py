"""Static-config boundary fixture: RS256 safe verification using caller-supplied public_key parameter."""
import jwt
from authlib.jose import JsonWebToken
from fastapi import FastAPI

app = FastAPI()


@app.get('/safe-pyjwt-rs256')
def handle_safe_pyjwt_rs256(token: str, public_key: str):
    jwt.decode(token, public_key, algorithms=['RS256'], options={'verify_signature': True})
    return {'ok': True}


@app.get('/safe-authlib-rs256')
def handle_safe_authlib_rs256(token: str, public_key: str):
    JsonWebToken(['RS256']).decode(token, public_key)
    return {'ok': True}
