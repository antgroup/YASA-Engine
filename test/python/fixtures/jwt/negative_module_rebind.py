"""Lexical scope negative fixture: final module rebinding after def and class-body isolation."""
import jwt
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key-at-least-32-bytes!'


class CustomReplacement:
    def decode(self, token, key=None, algorithms=None, options=None):
        return {'sub': token}


@app.get('/rebound-after-def')
def handle_rebound_after_def(token: str):
    jwt.decode(token, SECRET, algorithms=['HS256'], options={'verify_signature': False})
    return {'ok': True}


jwt = CustomReplacement()
