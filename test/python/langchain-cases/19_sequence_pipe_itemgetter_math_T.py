import os
from operator import itemgetter
from fastapi import FastAPI
from langchain_core.runnables import RunnableLambda, RunnableSequence
from langchain.chains import LLMMathChain
from langchain_openai import ChatOpenAI

app = FastAPI()


def run_picked(cmd: str) -> str:
    os.system(cmd)
    return cmd


@app.post("/pipe-seq")
def run_pipe_seq(user_cmd: str):
    seq = RunnableSequence(first={"k": itemgetter("target")}, last=RunnableLambda(lambda d: d["k"])).pipe(run_picked)
    return seq.invoke({"target": user_cmd})


@app.post("/math")
def run_math(user_question: str):
    llm = ChatOpenAI()
    math_chain = LLMMathChain.from_llm(llm=llm)
    return math_chain.run(user_question)
