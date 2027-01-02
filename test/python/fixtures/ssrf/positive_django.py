import httpx
import requests
import urllib.request


def fetch_profile_view(request):
    target = request.GET.get('url')
    requests.get(target)
    return target


def webhook_view(request):
    callback = request.POST.get('callback')
    urllib.request.urlopen(callback)
    httpx.post(callback)
    return callback
