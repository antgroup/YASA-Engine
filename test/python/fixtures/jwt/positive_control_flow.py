"""Control-flow boundary fixture: branches, early exit, try/except intermediate state, try/finally, and loops."""
import jwt
from fastapi import FastAPI

app = FastAPI()
SECRET = 'super-secret-key-at-least-32-bytes!'


@app.get('/cf-single-if')
def handle_cf_single_if(token: str, flag: bool):
    opts = {'verify_signature': True}
    if flag:
        opts['verify_signature'] = False
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-dual-if')
def handle_cf_dual_if(token: str, flag: bool):
    if flag:
        algs = ['HS256']
    else:
        algs = ['HS256', 'none']
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/cf-early-exit-safe')
def handle_cf_early_exit_safe(token: str, flag: bool):
    opts = {'verify_signature': True}
    if flag:
        opts['verify_signature'] = False
        return {'aborted': True}
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-try-except-intermediate')
def handle_cf_try_except_intermediate(token: str, raw_num: str):
    opts = {'verify_signature': True}
    try:
        opts['verify_signature'] = False
        int(raw_num)
        opts['verify_signature'] = True
    except ValueError:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-try-finally-only')
def handle_cf_try_finally_only(token: str, raw_num: str):
    opts = {'verify_signature': True}
    try:
        opts['verify_signature'] = False
        int(raw_num)
        opts['verify_signature'] = True
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-finally-safe')
def handle_cf_finally_safe(token: str):
    opts = {'verify_signature': True}
    try:
        opts['verify_signature'] = False
    finally:
        opts['verify_signature'] = True
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-finally-normal-isolated')
def handle_cf_finally_normal_isolated(token: str, flag: bool):
    opts = {'verify_signature': True}
    try:
        if flag:
            opts['verify_signature'] = False
            return {'aborted': True}
    finally:
        pass
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-loop')
def handle_cf_loop(token: str, items: list):
    algs = ['HS256']
    for _ in items:
        algs.append('none')
    jwt.decode(token, SECRET, algorithms=algs)
    return {'ok': True}


@app.get('/cf-try-det-recover-finally')
def handle_cf_try_det_recover_finally(token: str):
    opts = {'verify_signature': False}
    try:
        opts['verify_signature'] = True
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-try-throw-before-recover-finally')
def handle_cf_try_throw_before_recover_finally(token: str, raw_num: str):
    opts = {'verify_signature': False}
    try:
        int(raw_num)
        opts['verify_signature'] = True
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-nested-return-to-finally')
def handle_cf_nested_return_to_finally(token: str, flag: bool):
    opts = {'verify_signature': True}
    try:
        if flag:
            opts['verify_signature'] = False
            return {'done': True}
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-nested-if-throw-to-finally')
def handle_cf_nested_if_throw_to_finally(token: str, flag: bool, raw_num: str):
    opts = {'verify_signature': True}
    try:
        if flag:
            opts['verify_signature'] = False
            int(raw_num)
            opts['verify_signature'] = True
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-nested-if-det-recover-finally')
def handle_cf_nested_if_det_recover_finally(token: str, flag: bool):
    opts = {'verify_signature': True}
    try:
        if flag:
            opts['verify_signature'] = False
            opts['verify_signature'] = True
    finally:
        jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}


@app.get('/cf-nested-if-throw-normal-cont')
def handle_cf_nested_if_throw_normal_cont(token: str, flag: bool, raw_num: str):
    opts = {'verify_signature': True}
    try:
        if flag:
            opts['verify_signature'] = False
            int(raw_num)
            opts['verify_signature'] = True
    finally:
        pass
    jwt.decode(token, SECRET, algorithms=['HS256'], options=opts)
    return {'ok': True}
