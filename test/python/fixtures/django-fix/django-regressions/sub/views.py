import os

from django.http import HttpResponse


def sub_typed_view(request):
    cmd = request.GET.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def sub_safe_view(request):
    os.system("echo safe")
    return HttpResponse("ok")


def sub_included_view(request):
    cmd = request.GET.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")
