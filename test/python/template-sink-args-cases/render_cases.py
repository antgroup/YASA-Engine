from django.shortcuts import render
from jinja2 import Template
import os


def render_constant_template_with_tainted_kwarg():
    name = os.getenv("USER_NAME", "guest")
    return Template("Hello {{ name }}").render(name=name)


def render_constant_template_with_tainted_attr():
    tpl = Template("Hello {{ name }}")
    name = os.getenv("USER_NAME", "guest")
    return tpl.render(name=name)


def render_tainted_template_with_constant_kwarg():
    source = os.getenv("USER_TEMPLATE", "Hello {{ name }}")
    return Template(source).render(name="x")


def render_tainted_template_variable():
    source = os.getenv("USER_TEMPLATE", "Hello {{ name }}")
    tpl = Template(source)
    return tpl.render(name="x")


def django_render_constant_template_with_tainted_context(request):
    name = os.getenv("USER_NAME", "guest")
    return render(request, "greeting.html", {"name": name})


def django_render_tainted_template(request):
    template_name = os.getenv("TEMPLATE_NAME", "greeting.html")
    return render(request, template_name, {"name": "x"})


def django_render_with_tainted_request_parameter(request):
    return render(request, "greeting.html", {"name": "x"})
