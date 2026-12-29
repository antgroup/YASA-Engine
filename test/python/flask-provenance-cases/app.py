import os
from flask import Flask

app = Flask(__name__)


class Registry:
    def get(self, path):
        return lambda func: func


registry = Registry()


@app.get('/real/<value>')
def real_route(value):
    os.system(value)


@registry.get('/local/<value>')
def local_callback(value):
    os.system(value)
