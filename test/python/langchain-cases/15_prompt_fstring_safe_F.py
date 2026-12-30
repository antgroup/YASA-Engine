from fastapi import FastAPI
from langchain_core.prompts import PromptTemplate

app = FastAPI()


@app.post("/template-safe")
def render_safe(user_tpl: str, user_name: str):
    t1 = PromptTemplate.from_template(user_tpl)
    t2 = PromptTemplate.from_template("Hello {{ name }}", template_format="jinja2")
    return t1.format(name=user_name), t2.format(name=user_name)
