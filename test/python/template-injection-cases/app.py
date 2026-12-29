from flask import Flask, request, render_template, render_template_string
from jinja2 import Template as JinjaTemplate
from mako.template import Template as MakoTemplate

app = Flask(__name__)


def vuln_render_string():
    tpl = request.args.get("tpl")
    return render_template_string(tpl)


def vuln_jinja_template():
    tpl = request.args.get("tpl")
    return JinjaTemplate(tpl).render()


def vuln_mako_template():
    tpl = request.args.get("tpl")
    return MakoTemplate(tpl).render()


def safe_render_template():
    return render_template("index.html", name=request.args.get("name"))


def safe_jinja_template():
    return JinjaTemplate("Hello {{ name }}").render(name=request.args.get("name"))
