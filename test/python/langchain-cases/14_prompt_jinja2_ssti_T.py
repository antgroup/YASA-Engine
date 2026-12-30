from fastapi import FastAPI
from langchain_core.prompts import PromptTemplate

app = FastAPI()


@app.post("/template")
def render_prompt(user_tpl: str):
    tpl = PromptTemplate.from_template(user_tpl, template_format="jinja2")
    return tpl.format(name="world")
