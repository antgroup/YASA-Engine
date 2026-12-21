from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def test_async_and_sync_functions(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text(
        "async def fetch(key: int) -> str:\n    return str(key)\n"
        "def sync():\n    return 'async'\n",
        encoding="utf-8",
    )
    funcs = AstSearchClient().extract_function_defs("python", path, tmp_path)
    assert [fn.signature for fn in funcs] == [
        "async def fetch(key: int) -> str",
        "def sync()",
    ]


def test_decorated_coroutine(tmp_path):
    path = tmp_path / "worker.py"
    path.write_text("@trace\nasync def run():\n    pass\n", encoding="utf-8")
    fn, = AstSearchClient().extract_function_defs("python", path, tmp_path)
    assert fn.signature == "async def run()"


def test_async_method_summary(tmp_path):
    path = tmp_path / "worker.py"
    path.write_text("class Worker:\n    async def run(self):\n        pass\n", encoding="utf-8")
    cls, = AstSearchClient().find_all_classes_by_name("python", path, "Worker", tmp_path)
    assert [method.signature for method in cls.methods] == ["async def run(self)"]
