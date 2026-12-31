from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/download")
def download(request: Request):
    name = request.query_params.get("file")
    with open(name, "r") as stream:
        return stream.read()


def django_download(request):
    name = request.GET.get("file")
    with open(name, "r") as stream:
        return stream.read()
