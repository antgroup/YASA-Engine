import os
import pickle
import requests
from pyramid.view import view_config
import pyramid.view as pv


@view_config(route_name="params_view", renderer="json")
def params_view(request):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}


@view_config(route_name="get_view", renderer="json")
def get_view(request):
    expr = request.GET["expr"]
    eval(expr)
    return {"ok": True}


@view_config(route_name="post_view", renderer="json")
def post_view(request):
    cmd = request.POST.get("cmd")
    os.system(cmd)
    return {"ok": True}


@view_config(route_name="json_body_view", renderer="json")
def json_body_view(request):
    url = request.json_body.get("url")
    requests.get(url)
    return {"ok": True}


@view_config(route_name="ctx_matchdict_view", renderer="json")
def ctx_matchdict_view(context, request):
    path = request.matchdict["file"]
    return open(path).read()


@pv.view_config(route_name="headers_cookies_view", renderer="json")
def headers_cookies_view(req):
    cmd = req.headers.get("X-Cmd")
    os.popen(cmd)
    return {"ok": True}


@view_config(route_name="body_view", renderer="json")
def body_view(request):
    payload = request.body
    pickle.loads(payload)
    return {"ok": True}


@view_config(route_name="text_view", renderer="json")
def text_view(request):
    raw = request.text
    exec(raw)
    return {"ok": True}


@view_config(route_name="cookie_view", renderer="json")
def cookie_view(request):
    target = request.cookies.get("target")
    requests.post(target)
    return {"ok": True}


@view_config(route_name="meta_view", renderer="json")
def meta_view(request):
    q = request.query_string
    os.system(q)
    return {"ok": True}


@view_config(route_name="default_opt_view", renderer="json")
def default_opt_view(request, options=None):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True, "options": options}
