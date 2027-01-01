import codecs
import io
import shutil
from fastapi import FastAPI

app = FastAPI()


@app.get("/codecs-open")
def read_with_codecs(target_file: str):
    return codecs.open(target_file, "r", encoding="utf-8")


@app.get("/io-open")
def read_with_io(target_file: str):
    return io.open(target_file, "r", encoding="utf-8")


@app.get("/shutil-copy")
def copy_src(src: str):
    return shutil.copy(src, "/tmp/cache/out.txt")


@app.get("/shutil-copy2")
def copy2_src(src: str):
    return shutil.copy2(src, "/tmp/cache/out.txt")


@app.get("/shutil-copyfile")
def copyfile_dst(dst: str):
    return shutil.copyfile("/tmp/template.txt", dst)


@app.get("/safe-codecs-encoding")
def safe_codecs_encoding(enc: str):
    return codecs.open("/tmp/static.txt", "r", encoding=enc)
