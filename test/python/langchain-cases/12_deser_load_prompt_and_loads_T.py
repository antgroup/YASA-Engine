from fastapi import FastAPI
from langchain.prompts import load_prompt
from langchain_core.load import loads as lc_loads
from langchain_community.vectorstores import FAISS

app = FastAPI()


@app.post("/load-all")
def load_untrusted(prompt_path: str, serialized_json: str, index_dir: str):
    p = load_prompt(prompt_path)
    obj = lc_loads(serialized_json)
    store = FAISS.load_local(index_dir, None, allow_dangerous_deserialization=True)
    return p, obj, store
