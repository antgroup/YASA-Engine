"""Static-config boundary fixture: PyJWT dict/list mutations, aliasing, keys, self-rebind, and *args slot expansion."""
import jwt
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key-at-least-32-bytes!'


@app.get('/mut-update')
def handle_mut_update(token: str):
    opts = {'verify_signature': True}
    opts.update({'verify_signature': False})
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/mut-extend')
def handle_mut_extend(token: str):
    algs = ['HS256']
    algs.extend(['none'])
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/mut-insert')
def handle_mut_insert(token: str):
    algs = ['HS256']
    algs.insert(0, 'NONE')
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/mut-set-add')
def handle_mut_set_add(token: str):
    algs = {'HS256'}
    algs.add('none')
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/alias-mutate')
def handle_alias_mutate(token: str):
    opts = {'verify_signature': True}
    alias = opts
    alias['verify_signature'] = False
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/const-key')
def handle_const_key(token: str):
    key_name = 'verify_signature'
    opts = {'verify_signature': True}
    opts[key_name] = False
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/spread-args-config')
def handle_spread_args_config(token: str):
    args = [token, SECRET, ['none']]
    jwt.decode(*args)
    return {'ok': True}


@app.get('/empty-spread-then-token')
def handle_empty_spread_then_token(token: str):
    empty = []
    jwt.decode(*empty, token, options={'verify_signature': False})
    return {'ok': True}


@app.get('/self-rebind-dict')
def handle_self_rebind_dict(token: str):
    opts = {'verify_signature': False}
    opts = {**opts, 'verify_exp': True}
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/self-rebind-list')
def handle_self_rebind_list(token: str):
    algs = ['HS256']
    algs = algs + ['none']
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/seq-subscript-write')
def handle_seq_subscript_write(token: str):
    algs = ['HS256']
    algs[0] = 'none'
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/cond-alias-dual')
def handle_cond_alias_dual(token: str, flag: bool):
    a = {'verify_signature': True}
    b = {'verify_signature': True}
    if flag:
        alias = a
    else:
        alias = b
    alias['verify_signature'] = False
    jwt.decode(token, SECRET, algorithms=['HS256'], options=a)
    jwt.decode(token, SECRET, algorithms=['HS256'], options=b)
    return {'ok': True}


@app.get('/both-violations')
def handle_both_violations(token: str):
    jwt.decode(token, SECRET, algorithms=['none'], options={'verify_signature': False})
    return {'ok': True}


@app.get('/const-alg-var')
def handle_const_alg_var(token: str):
    alg_name = 'none'
    algs = [alg_name]
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/const-alg-append')
def handle_const_alg_append(token: str):
    alg_name = 'NONE'
    algs = ['HS256']
    algs.append(alg_name)
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}
