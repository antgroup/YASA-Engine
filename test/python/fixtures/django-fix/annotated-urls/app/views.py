import os

from django.http import HttpResponse


def typed_view(request):
    cmd = request.GET.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def aug_view(request):
    cmd = request.POST.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def plain_view(request):
    cmd = request.GET.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def safe_view(request):
    os.system("echo ok")
    return HttpResponse("ok")
