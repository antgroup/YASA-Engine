import os
from fastapi import FastAPI
from langchain_core.runnables import RunnableLambda, RunnablePassthrough

app = FastAPI()


def const_cmd(_x: str) -> str:
    return "ls -la"


def run_safe_from_dict(payload: dict) -> str:
    os.system(payload["safe"])
    return "ok"


@app.post("/dict-safe")
def handle_dict_safe(user_cmd: str):
    chain = {"cmd": RunnablePassthrough(), "safe": RunnableLambda(const_cmd)} | RunnableLambda(run_safe_from_dict)
    return chain.invoke(user_cmd)
