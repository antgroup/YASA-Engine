from fastapi import FastAPI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_openai import ChatOpenAI

app = FastAPI()


@app.post("/eval-output")
def eval_chain_output(user_expr: str):
    prompt = ChatPromptTemplate.from_template("{q}")
    llm = ChatOpenAI()
    chain = (prompt | llm | StrOutputParser()).with_config({"run_name": "eval_demo"}).with_retry()
    generated = chain.invoke({"q": user_expr})
    return eval(generated)


@app.post("/batch-eval")
def batch_chain_output(user_expr: str):
    llm = ChatOpenAI()
    out = llm.invoke(user_expr)
    return exec(out.content)
