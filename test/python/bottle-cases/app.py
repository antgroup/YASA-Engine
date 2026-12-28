import os
from bottle import Bottle, route, request
from .handlers import run_cmd as run_view, login
from . import handlers

app = Bottle()


@app.get('/decorator/<name>')
def decorator_route(name):
    cmd = request.query.get('cmd') or request.forms.get('cmd')
    return os.system(cmd)


@route('/plain', method='POST')
def plain_route():
    raw = request.body.read()
    return eval(raw)


app.get('/positional', run_view)
app.route('/method', 'POST', login)
app.route('/qualified', callback=handlers.inspect_user)
app.post('/keyword', callback=handlers.save_file)
