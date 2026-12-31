from types import SimpleNamespace


def read_download():
    download = SimpleNamespace(path="report.txt")
    with open(download.path, "r") as stream:
        return stream.read()
