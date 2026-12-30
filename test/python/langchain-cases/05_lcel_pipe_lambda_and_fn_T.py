import os
from fastapi import FastAPI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnableLambda
from langchain_openai import ChatOpenAI

app = FastAPI()


def format_cmd(text: str) -> str:
    return f"echo {text}"


def execute_cmd(cmd: str) -> str:
    os.system(cmd)
    return cmd


@app.post("/run")
def run_agent(user_query: str):
    prompt = ChatPromptTemplate.from_template("Answer: {q}")
    llm = ChatOpenAI(model="gpt-4o-mini")
    chain = prompt | llm | StrOutputParser() | RunnableLambda(format_cmd) | execute_cmd
    return chain.invoke({"q": user_query})
