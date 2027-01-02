from django.http import HttpResponse
from xml.dom import pulldom
from lxml import etree


def parse_xml_view(request):
    body = request.body
    etree.fromstring(body, parser=etree.XMLParser(resolve_entities=True))
    return HttpResponse("ok")


def pulldom_view(request):
    xml_text = request.GET.get("xml")
    for _ev, _node in pulldom.parseString(xml_text):
        pass
    return HttpResponse("ok")
