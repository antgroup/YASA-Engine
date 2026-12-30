from fastapi import FastAPI
from langchain_community.vectorstores import FAISS

app = FastAPI()


@app.post("/load-safe")
def load_safe_store(index_dir: str):
    s1 = FAISS.load_local(index_dir, None, allow_dangerous_deserialization=False)
    s2 = FAISS.load_local(index_dir, None)
    s3 = FAISS.load_local("/var/data/static_index", None, allow_dangerous_deserialization=True)
    return s1, s2, s3
