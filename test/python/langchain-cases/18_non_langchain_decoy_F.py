import json
from fastapi import FastAPI

app = FastAPI()


class ShellTool:
    def invoke(self, text: str) -> str:
        return text.upper()


def load_prompt(name: str) -> str:
    return f"prompt:{name}"


class PromptTemplate:
    @staticmethod
    def from_template(tpl: str, template_format: str = "jinja2") -> str:
        return tpl


@app.post("/decoy")
def run_decoy(user_text: str):
    s = ShellTool().invoke(user_text)
    p = load_prompt(user_text)
    t = PromptTemplate.from_template(user_text, template_format="jinja2")
    j = json.loads(user_text)
    bits = 1 | 2
    return s, p, t, j, bits
