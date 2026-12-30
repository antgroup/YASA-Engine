import requests
from flask import request


def read_query_file():
    name = request.args.get("file")
    with open(name, "r") as stream:
        return stream.read()


def read_form_file():
    name = request.form.get("file")
    with open(name, "r") as stream:
        return stream.read()


def read_header_file():
    name = request.headers.get("X-File")
    with open(name, "r") as stream:
        return stream.read()


def fetch_url():
    url = request.args.get("url")
    return requests.get(url)


def query_user(cursor):
    user_id = request.args.get("id")
    cursor.execute("SELECT name FROM items WHERE id = " + user_id)
