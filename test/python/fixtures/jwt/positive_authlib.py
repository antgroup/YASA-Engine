from authlib.jose import JsonWebToken
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key'


@app.get('/authlib-inline')
def handle_authlib_inline(token: str):
    claims = JsonWebToken(['none']).decode(token, SECRET)
    return {'claims': claims}


@app.get('/authlib-instance')
def handle_authlib_instance(token: str):
    decoder = JsonWebToken(['HS256', 'NONE'])
    claims = decoder.decode(token, SECRET)
    return {'claims': claims}
