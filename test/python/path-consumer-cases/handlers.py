from pathlib import Path

from aiohttp import web
from aiohttp.web_fileresponse import FileResponse as Response


def plain_open(request):
    relative = request.args.get("file")
    return open(Path("assets").joinpath(relative), "rb")


def response(request):
    relative = request.args.get("file")
    return web.FileResponse(Path(relative).resolve())


def aliased_response(request):
    relative = request.args.get("file")
    return Response(Path("assets").joinpath(relative).resolve())


def path_open(request):
    path = Path(request.args.get("file"))
    return path.open("rb")


def constant_path(request):
    web.FileResponse("index.html", headers=request.headers)
    return Path("index.html").open()


def resolved_open(request):
    directory = Path("assets")
    path = directory.joinpath(request.args.get("file")).resolve()
    return path.open()


def keyword_response(request):
    return web.FileResponse(headers={}, path=request.args.get("file"))


def constant_keyword_path(request):
    return web.FileResponse(headers=request.headers, path="index.html")


def immutable_path(request):
    base = Path("assets")
    base.joinpath(request.args.get("file"))
    return base.resolve(strict=request.args.get("strict")).open()
