import os
from langchain_core.tools import StructuredTool, Tool


def exec_code(code: str) -> str:
    exec(code)
    return "ok"


def exec_cmd(cmd: str) -> str:
    os.system(cmd)
    return "ok"


tool_a = Tool(name="code_tool", func=exec_code, description="run code")
tool_b = StructuredTool.from_function(func=exec_cmd, name="cmd_tool")
