"""Safe negative fixture using HS256 (32+ byte secret), valid dict merges, and non-JWT calls."""
import base64
import jwt
from fastapi import FastAPI

app = FastAPI()
HS256_SECRET = 'super-secret-hs256-key-at-least-32-bytes!'
STATIC_TOKEN = 'eyJhbGciOiJub25lIn0.e30.'


class CustomVerifier:
    def decode(self, token, key=None, options=None):
        return {'token': token}


@app.get('/safe-hs256')
def handle_safe_hs256(token: str):
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'])
    return {'ok': True}


@app.get('/safe-reassigned-and-merged')
def handle_safe_reassigned_and_merged(token: str):
    opts = {'verify_signature': False}
    opts = {'verify_signature': True}
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=opts)
    base_kw = {'options': {'verify_signature': False}}
    merged_kw = {**base_kw, 'options': {'verify_signature': True}}
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], **merged_kw)
    return {'ok': True}


@app.get('/safe-mutations-cleared')
def handle_safe_mutations_cleared(token: str):
    algs = ['HS256', 'none']
    algs.clear()
    algs.append('HS256')
    jwt.decode(token, HS256_SECRET, algorithms=algs)
    opts = {'verify_signature': False}
    opts.pop('verify_signature')
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=opts)
    opts2 = {'verify_signature': False}
    opts2.clear()
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=opts2)
    opts3 = {'verify_signature': False}
    alias = opts3
    alias['verify_signature'] = True
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=opts3)
    return {'ok': True}


@app.get('/safe-dynamic-key')
def handle_safe_dynamic_key(token: str, dyn_key: str):
    opts = {'verify_signature': True}
    opts[dyn_key] = False
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/safe-bytes-decode')
def handle_safe_bytes_decode(raw: bytes):
    text = raw.decode('utf-8')
    return {'text': text}


@app.get('/safe-base64-and-custom')
def handle_safe_base64_and_custom(token: str):
    decoded = base64.b64decode(token)
    custom = CustomVerifier()
    custom.decode(token, HS256_SECRET, options={'verify_signature': False})
    return {'decoded': str(decoded)}


@app.get('/safe-unverified-header')
def handle_safe_unverified_header(token: str):
    header = jwt.get_unverified_header(token)
    return {'header': header}


@app.get('/safe-static-and-nontoken-taint')
def handle_safe_static_and_nontoken_taint(user_extra: str):
    jwt.decode(STATIC_TOKEN, options={'verify_signature': False})
    static_args = [STATIC_TOKEN, user_extra, ['HS256'], {'verify_signature': False}]
    jwt.decode(*static_args)
    kw = {'jwt': STATIC_TOKEN, 'extra': user_extra, 'options': {'verify_signature': False}}
    jwt.decode(**kw)
    return {'ok': True}


@app.get('/safe-alias-detach')
def handle_safe_alias_detach(token: str):
    orig = {'verify_signature': True}
    alias = orig
    alias = {'verify_signature': False}
    jwt.decode(token, HS256_SECRET, algorithms=['HS256'], options=orig)
    return {'ok': True}
