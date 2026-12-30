from fastapi import FastAPI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_openai import ChatOpenAI
from langchain_experimental.tools import PythonREPLTool
from langchain_experimental.utilities import PythonREPL

app = FastAPI()


@app.post("/repl-pipe")
def run_repl_pipe(user_prompt: str):
    prompt = ChatPromptTemplate.from_template("{q}")
    llm = ChatOpenAI()
    repl_tool = PythonREPLTool()
    chain = prompt | llm | StrOutputParser() | repl_tool
    return chain.invoke({"q": user_prompt})


@app.post("/repl-direct")
def run_repl_direct(code_snippet: str):
    repl = PythonREPL()
    return repl.run(code_snippet)
