import requests


def fetch_links(connection):
    rows = connection.execute("SELECT link FROM bookmarks")
    for row in rows:
        requests.get(row[0])
