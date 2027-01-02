import ipaddress
from urllib.parse import quote, quote_plus, urlparse
import requests
from fastapi import FastAPI

ALLOWED_HOSTS = {'api.example.com'}
BLOCKED_HOSTS = {'169.254.169.254'}
MUTABLE_HOSTS = ['api.example.com']
REBOUND_HOSTS = {'api.example.com'}

app = FastAPI()


def passthrough_encoder(value: str, safe: str = ''):
    return value


def build_item_url(item_id: str, quote):
    return f"https://api.example.com/items/{quote(item_id, safe='')}"


@app.get('/after-sink')
def handle_after_sink(url: str):
    requests.get(url)
    if urlparse(url).hostname in ALLOWED_HOSTS:
        pass
    return {'ok': True}


@app.get('/wrong-var')
def handle_wrong_var(url: str, other_url: str):
    if urlparse(other_url).hostname in ALLOWED_HOSTS:
        requests.get(url)
    return {'ok': True}


@app.get('/reassigned')
def handle_reassigned(url: str, next_url: str):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return {'error': 'bad'}
    url = next_url
    requests.get(url)
    return {'ok': True}


@app.get('/no-exit')
def handle_no_exit(url: str):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        _ = 'warn'
    requests.get(url)
    return {'ok': True}


@app.get('/blocklist')
def handle_blocklist(url: str):
    if urlparse(url).hostname in BLOCKED_HOSTS:
        return {'error': 'blocked'}
    requests.get(url)
    return {'ok': True}


@app.get('/swallowed-except')
def handle_swallowed_except(url: str):
    parsed = urlparse(url)
    try:
        if not ipaddress.ip_address(parsed.hostname).is_global:
            return {'error': 'not-global'}
    except ValueError:
        pass
    requests.get(url)
    return {'ok': True}


@app.get('/startswith')
def handle_startswith(url: str):
    if url.startswith('https://api.example.com'):
        requests.get(url)
    return {'ok': True}


@app.get('/dynamic-allowlist')
def handle_dynamic_allowlist(url: str, dynamic_hosts: str):
    if urlparse(url).hostname in dynamic_hosts:
        requests.get(url)
    return {'ok': True}


@app.get('/shadowed-allowlist')
def handle_shadowed_allowlist(url: str, ALLOWED_HOSTS: str):
    if urlparse(url).hostname in ALLOWED_HOSTS:
        requests.get(url)
    return {'ok': True}


@app.get('/single-ip-flag')
def handle_single_ip_flag(url: str):
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(host)
    if ip.is_loopback:
        return {'error': 'loopback'}
    requests.get(url)
    return {'ok': True}


@app.get('/loop-reassign')
def handle_loop_reassign(url: str, fallback: str):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return {'error': 'bad'}
    for _ in ['a']:
        url = fallback
    requests.get(url)
    return {'ok': True}


@app.get('/except-reassign')
def handle_except_reassign(url: str, fallback: str):
    host = urlparse(url).hostname
    try:
        if not ipaddress.ip_address(host).is_global:
            return {'error': 'not-global'}
    except ValueError:
        url = fallback
    requests.get(url)
    return {'ok': True}


@app.get('/quote-plus-safe-arg')
def handle_quote_plus_safe_arg(item_id: str):
    requests.get(f"https://api.example.com/items/{quote_plus(item_id, safe='/')}")
    return {'ok': True}


@app.get('/param-shadow-quote')
def handle_param_shadow_quote(item_id: str):
    requests.get(build_item_url(item_id, passthrough_encoder))
    return {'ok': True}


@app.get('/local-def-quote')
def handle_local_def_quote(item_id: str):
    def quote(val, safe=''):
        return val
    requests.get(f"https://api.example.com/items/{quote(item_id, safe='')}")
    return {'ok': True}


@app.get('/mutated-allowlist')
def handle_mutated_allowlist(url: str, extra: str):
    MUTABLE_HOSTS.append(extra)
    if urlparse(url).hostname in MUTABLE_HOSTS:
        requests.get(url)
    return {'ok': True}


@app.get('/post-def-rebind')
def handle_post_def_rebind(url: str):
    if urlparse(url).hostname in REBOUND_HOSTS:
        requests.get(url)
    return {'ok': True}


REBOUND_HOSTS = {'api.example.com', 'extra.example.com'}
