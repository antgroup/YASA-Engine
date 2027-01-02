from fastapi import FastAPI, Request
from lxml import etree

app = FastAPI()


def parse_payload(raw_xml):
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(raw_xml, parser=parser)


def parse_with_parser(raw_xml, parser):
    return etree.fromstring(raw_xml, parser=parser)


@app.post("/parse")
async def parse_endpoint(request: Request):
    body = await request.body()
    parse_payload(body)
    return {"ok": True}


@app.post("/parse-passed")
async def parse_passed_endpoint(request: Request):
    body = await request.body()
    safe_p = etree.XMLParser(resolve_entities=False)
    unsafe_p = etree.XMLParser(resolve_entities=True)
    parse_with_parser(body, safe_p)
    parse_with_parser(body, unsafe_p)
    return {"ok": True}
