from fastapi import FastAPI
from langchain_community.document_loaders import WebBaseLoader, RecursiveUrlLoader
from langchain_community.utilities import TextRequestsWrapper

app = FastAPI()


@app.get("/fetch")
def fetch_url(target_url: str):
    docs1 = WebBaseLoader(target_url).load()
    docs2 = RecursiveUrlLoader(url=target_url).load()
    req = TextRequestsWrapper()
    resp = req.get(target_url)
    safe_docs = WebBaseLoader("https://docs.python.org").load()
    return docs1, docs2, resp, safe_docs
