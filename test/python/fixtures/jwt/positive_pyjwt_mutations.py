import jwt
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key'


@app.get('/dict-var')
def handle_dict_var(token: str):
    opts = {'verify_signature': False, 'verify_exp': True}
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/dict-mutation')
def handle_dict_mutation(token: str):
    opts = {'verify_signature': True}
    opts['verify_signature'] = False
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/alg-mutation')
def handle_alg_mutation(token: str):
    algs = ['HS256']
    algs.append('none')
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/no-key-opts')
def handle_no_key_opts(token: str):
    jwt.decode(token, options={'verify_signature': False})
    return {'ok': True}


@app.get('/spread-kwargs')
def handle_spread_kwargs(token: str):
    kw = {'options': {'verify_signature': False}}
    jwt.decode(token, SECRET, **kw)
    return {'ok': True}


@app.get('/spread-args')
def handle_spread_args(token: str):
    args = [token]
    jwt.decode(*args, options={'verify_signature': False})
    return {'ok': True}


@app.get('/snapshot-before-fix')
def handle_snapshot_before_fix(token: str):
    opts = {'verify_signature': False}
    jwt.decode(token, SECRET, options=opts)
    opts['verify_signature'] = True
    return {'ok': True}
