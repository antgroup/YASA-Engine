"""Static-config boundary fixture: python-jose 3.x unverified claims, verify_disabled, and alg_none."""
from jose import jwt
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key-at-least-32-bytes!'


@app.get('/jose-unverified')
def handle_jose_unverified(token: str):
    claims = jwt.get_unverified_claims(token)
    return {'claims': claims}


@app.get('/jose-verify-disabled')
def handle_jose_verify_disabled(token: str):
    claims = jwt.decode(token, SECRET, algorithms=['HS256'], options={'verify_signature': False})
    return {'claims': claims}


@app.get('/jose-alg-none')
def handle_jose_alg_none(token: str):
    claims = jwt.decode(token, SECRET, algorithms=['none'])
    return {'claims': claims}


@app.get('/jose-both')
def handle_jose_both(token: str):
    claims = jwt.decode(token, SECRET, algorithms=['none'], options={'verify_signature': False})
    return {'claims': claims}
