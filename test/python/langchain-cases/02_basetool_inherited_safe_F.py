import os
from langchain_core.tools import BaseTool


class SafeTool(BaseTool):
    name: str = "safe_tool"

    def _run(self, query: str, run_manager=None) -> str:
        fixed = "echo hello"
        os.system(fixed)
        return str(run_manager)
