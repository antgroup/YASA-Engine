from urllib.parse import quote
import requests
from fastapi import FastAPI

app = FastAPI()


@app.get('/construct')
def handle_construct(host: str, sub: str, item_id: str):
    requests.get(f'https://{host}/api')
    requests.get('https://api.' + sub + '/v1')
    requests.get(f'https://api.example.com/items/{item_id}')
    requests.get('https://api.example.com/items/' + item_id)
    requests.get('https://api.example.com/items/%s' % item_id)
    requests.get('https://api.example.com/items/{}'.format(item_id))
    requests.get(f'https://api.example.com/files/{quote(item_id)}')
    return {'ok': True}
