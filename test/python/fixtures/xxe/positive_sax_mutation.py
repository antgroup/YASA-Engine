import io
import xml.sax
from xml.sax.handler import feature_external_ges
from flask import Flask, request

app = Flask(__name__)


@app.route("/sax-false-to-true")
def handle_sax_false_to_true():
    data = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, False)
    parser.parse(io.BytesIO(data))
    parser.setFeature(feature_external_ges, True)
    parser.parse(io.BytesIO(data))
    return "ok"


@app.route("/sax-true-to-false")
def handle_sax_true_to_false():
    data = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    parser.setFeature(feature_external_ges, False)
    parser.parse(io.BytesIO(data))
    return "ok"


@app.route("/sax-reassign")
def handle_sax_reassign():
    data = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, False)
    parser.parse(io.BytesIO(data))
    return "ok"
