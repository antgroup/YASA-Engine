import os

from django.http import HttpResponse
from django.views import View


class SharedKwargsMixin:
    def _shared_helper(self):
        return self.kwargs["cmd"]


class BaseItemView(View):
    def _helper(self):
        return self.kwargs["cmd"]

    def get(self, request, *args, **kwargs):
        os.system(self.kwargs["cmd"])
        return HttpResponse("base")


class ItemView(SharedKwargsMixin, BaseItemView):
    def get(self, request, *args, **kwargs):
        os.system(self.kwargs["cmd"])
        return HttpResponse("ok")

    def post(self, request, *args, **kwargs):
        os.system(self._helper())
        return HttpResponse("ok")

    def put(self, request, *args, **kwargs):
        class LocalHelper:
            def __init__(self, kwargs):
                self.kwargs = kwargs

            def run(self):
                os.system(self.kwargs["cmd"])

        LocalHelper({"cmd": "ls"}).run()
        return HttpResponse("ok")


class PositionalView(View):
    def delete(self, request, *args, **kwargs):
        os.system(self.args[0])
        return HttpResponse("ok")


class PlainHelper:
    def __init__(self, kwargs):
        self.kwargs = kwargs

    def run(self):
        os.system(self.kwargs["cmd"])


class PlainArgsHelper:
    def __init__(self, args):
        self.args = args

    def run(self):
        os.system(self.args[0])


class PlainSharedConsumer(SharedKwargsMixin):
    def __init__(self, kwargs):
        self.kwargs = kwargs

    def run(self):
        os.system(self._shared_helper())


def helper_entry(request):
    helper = PlainHelper({"cmd": "ls"})
    helper.run()
    return HttpResponse("ok")


def safe_args_entry(request):
    helper = PlainArgsHelper(["ls"])
    helper.run()
    return HttpResponse("ok")


def shared_non_cbv_entry(request):
    consumer = PlainSharedConsumer({"cmd": "ls"})
    consumer.run()
    return HttpResponse("ok")
