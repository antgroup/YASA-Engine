import os

from django.http import HttpResponse


def direct_view(request):
    cmd = request.GET.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def keyword_view(request):
    cmd = request.POST.get("cmd", "")
    os.system(cmd)
    return HttpResponse("ok")


def regex_view(request, cmd):
    os.system(cmd)
    return HttpResponse("ok")
