import os
from fastapi import FastAPI
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_openai import ChatOpenAI
from langserve import add_routes

app = FastAPI()


class EvalCallbackHandler(BaseCallbackHandler):
    def on_llm_end(self, response, run_id=None, **kwargs):
        eval(response.content)


def run_exposed(cmd: str) -> str:
    os.system(cmd)
    return cmd


prompt = ChatPromptTemplate.from_template("{q}")
llm = ChatOpenAI()
exposed_chain = prompt | llm | StrOutputParser() | run_exposed
add_routes(app, exposed_chain, path="/chat")
