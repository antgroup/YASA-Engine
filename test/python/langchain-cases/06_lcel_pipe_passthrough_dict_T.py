import os
from fastapi import FastAPI
from langchain_core.runnables import RunnableLambda, RunnablePassthrough

app = FastAPI()


def const_cmd(_x: str) -> str:
    return "ls -la"


def run_from_dict(payload: dict) -> str:
    os.system(payload["cmd"])
    return "ok"


@app.post("/dict")
def handle_dict(user_cmd: str):
    chain = {"cmd": RunnablePassthrough(), "safe": RunnableLambda(const_cmd)} | RunnableLambda(run_from_dict)
    return chain.invoke(user_cmd)
