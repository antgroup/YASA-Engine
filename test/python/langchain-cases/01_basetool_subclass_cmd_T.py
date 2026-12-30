import os
from langchain_core.tools import BaseTool


class AppBaseTool(BaseTool):
    name: str = "app_base"


class ShellRunnerTool(AppBaseTool):
    name: str = "shell_runner"

    def _run(self, query: str, run_manager=None) -> str:
        os.system(query)
        return "done"
