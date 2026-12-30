import subprocess
from langchain_core.tools import tool as lc_tool
from langchain_core.runnables import chain as lc_chain


@lc_tool("calc_eval")
def calc_eval(expr: str) -> str:
    return str(eval(expr))


@lc_chain
def run_pipeline(cmd: str) -> str:
    subprocess.run(cmd, shell=True)
    return "ok"
