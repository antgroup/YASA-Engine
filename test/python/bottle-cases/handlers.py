import os
from bottle import request


def run_cmd():
    cmd = request.forms.get('cmd')
    return os.system(cmd)


def login():
    name = request.json.get('name') if hasattr(request.json, 'get') else request.json['name']
    return os.system('echo ' + name)


def inspect_user():
    path = request.GET.get('path')
    return open(path).read()


def save_file():
    target = request.params.get('target')
    return os.system(target)


def safe_handler():
    return 'constant'
