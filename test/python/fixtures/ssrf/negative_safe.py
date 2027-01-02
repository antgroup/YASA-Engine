import ipaddress
import urllib.request
from urllib.parse import quote, quote_plus, urlparse
import httpx
import requests
from fastapi import FastAPI

ALLOWED_HOSTS = {'api.example.com', 'cdn.example.com'}

app = FastAPI()


@app.post('/fixed-url')
def handle_fixed_url(q: str, body: str, token: str, method: str):
    requests.get('https://api.example.com/search', params={'q': q}, headers={'X-Token': token})
    requests.post('https://api.example.com/submit', data=body, json={'msg': q})
    requests.request(method, 'https://api.example.com/dynamic-method', json={'ok': True})
    httpx.get('https://api.example.com/items', params={'q': q})
    urllib.request.urlopen('https://api.example.com/static')
    fixed_req = urllib.request.Request(
        'https://api.example.com/static',
        data=body.encode('utf-8'),
        headers={'X-Token': token},
    )
    urllib.request.urlopen(fixed_req)
    requests.request(*('GET', 'https://api.example.com/spread-safe'))
    requests.request(*('GET',), 'https://api.example.com/multi-spread-safe')
    requests.request(*('GET',), *('https://api.example.com/multi-spread-safe-2',))
    requests.get('https://api.example.com/kwspread-safe', **{'params': {'q': q}})
    return {'ok': True}


@app.get('/allowlist')
def handle_allowlist(url: str):
    parsed = urlparse(url)
    if parsed.hostname in ALLOWED_HOSTS:
        requests.get(url)
    if urlparse(url).hostname == 'api.example.com':
        httpx.get(url)
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return {'error': 'forbidden'}
    requests.get(url)
    req = urllib.request.Request(url)
    urllib.request.urlopen(req)
    return {'ok': True}


@app.get('/ip-guard')
def handle_ip_guard(url: str):
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(host)
    if ip.is_private or ip.is_loopback:
        return {'error': 'private'}
    requests.get(url)
    return {'ok': True}


@app.get('/ip-try-guard')
def handle_ip_try_guard(url: str):
    parsed = urlparse(url)
    try:
        if not ipaddress.ip_address(parsed.hostname).is_global:
            return {'error': 'not-global'}
    except ValueError:
        return {'error': 'invalid'}
    requests.get(url)
    return {'ok': True}


@app.get('/sanitized-path')
def handle_sanitized_path(item_id: str, slug: str):
    safe_slug = quote(slug, safe='')
    item_num = int(item_id)
    requests.get(f'https://api.example.com/items/{safe_slug}')
    requests.get(f'https://api.example.com/items/{item_num}')
    requests.get(f'https://api.example.com/search?q={quote_plus(slug)}')
    requests.get(f'https://api.example.com/orders/{int(item_id)}')
    return {'ok': True}
