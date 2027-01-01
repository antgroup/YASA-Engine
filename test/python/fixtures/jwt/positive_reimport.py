from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key'


class LocalJwtStub:
    def decode(self, token, key=None, options=None):
        return {'sub': token}


@app.get('/reimport')
def handle_reimport(token: str):
    from jose import jwt
    jwt.decode(token, SECRET, options={'verify_signature': False})
    jwt = LocalJwtStub()
    jwt.decode(token, SECRET, options={'verify_signature': False})
    import jwt
    jwt.decode(token, SECRET, options={'verify_signature': False})
    return {'ok': True}
