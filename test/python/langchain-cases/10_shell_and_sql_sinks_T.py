from fastapi import FastAPI
from langchain_community.tools import ShellTool
from langchain_community.utilities import SQLDatabase
from langchain_community.tools.sql_database.tool import QuerySQLDataBaseTool

app = FastAPI()


@app.post("/shell")
def run_shell(user_cmd: str):
    shell = ShellTool()
    return shell.invoke(user_cmd)


@app.post("/sql")
def run_sql(sql_query: str):
    db = SQLDatabase.from_uri("sqlite:///app.db")
    db.run(sql_query)
    qtool = QuerySQLDataBaseTool(db=db)
    return qtool.invoke(sql_query)
