import os
from fastapi import FastAPI
from langchain_community.document_loaders import TextLoader
from langchain_community.tools import ShellTool
from langchain.agents import AgentExecutor
from langchain_experimental.agents import create_pandas_dataframe_agent
from langchain_openai import ChatOpenAI

app = FastAPI()


@app.post("/doc")
def read_doc(user_file: str):
    return TextLoader(user_file).load()


@app.post("/agent")
def run_agent(user_prompt: str):
    executor = AgentExecutor(agent=None, tools=[ShellTool()])
    return executor.invoke({"input": user_prompt})


@app.post("/pandas")
def run_pandas(user_question: str):
    llm = ChatOpenAI()
    agent = create_pandas_dataframe_agent(llm, None, allow_dangerous_code=True)
    return agent.invoke(user_question)
