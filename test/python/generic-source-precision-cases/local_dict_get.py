def load_config():
    settings = {"report": "summary.txt"}
    name = settings.get("report")
    with open(name, "r") as stream:
        return stream.read()
