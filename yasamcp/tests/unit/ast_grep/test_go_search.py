"""Go navigation through the AST client and the REPO-stage service."""

import asyncio
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.core.enums import Language
from yasa_mcp.service import code_search_service
from yasa_mcp.service.realtime import realtime_callgraph_service as callgraph
from yasa_mcp.tools.ast_grep.search.client import AstSearchClient
from yasa_mcp.tools.ast_grep.util import realtime_common
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool
from yasa_mcp.util import command_util


@pytest.fixture
def source(tmp_path):
    file_path = tmp_path / "store.go"
    file_path.write_text(
        """package store
import "io"
type (
    Box[T any] struct { value T }
    Label string
    Reader[T any] interface {
        io.Closer
        Read() T
    }
)
type Count = int

func NewBox[T any](value T) Box[T] {
    type Local struct{}
    makeBox := func() Box[T] { return Box[T]{value} }
    return makeBox()
}
func (b *Box[T]) Read() T { return b.value }
func (Box[T]) Empty() bool { return false }
func (label Label) Read() string { return string(label) }
func Summary(名 struct{ ID int }) (int, bool) { return 名.ID, true }
func assembly(x int) int
var callback = func() {}
// func Commented() {}
""",
        encoding="utf-8",
    )
    return file_path


def test_receiver_fqns_and_signatures(source):
    client = AstSearchClient()
    funcs = client.extract_function_defs(Language.GO.value, source)
    assert [f.fqn for f in funcs] == [
        "store.NewBox", "store.Box.Read", "store.Box.Empty",
        "store.Label.Read", "store.Summary", "store.assembly",
    ]
    assert funcs[0].signature == "func NewBox[T any](value T) Box[T]"
    assert funcs[1].signature == "func (b *Box[T]) Read() T"
    assert funcs[2].signature == "func (Box[T]) Empty() bool"
    assert funcs[4].signature == "func Summary(名 struct{ ID int }) (int, bool)"
    assert funcs[5].signature == "func assembly(x int) int"
    assert [f.fqn for f in client.find_functions_by_name("golang", source, "Read")] == [
        "store.Box.Read", "store.Label.Read",
    ]
    assert client.find_functions_by_name("golang", source, "Re") == []


def test_grouped_types_interfaces_and_local_declarations(source):
    client = AstSearchClient()
    box = client.find_class_by_name("golang", source, "Box")
    assert box.fqn == "store.Box"
    assert box.content == "Box[T any] struct { value T }"
    assert box.location.start_line == box.location.end_line == 4
    assert [(m.name, m.line) for m in box.methods] == [("Read", 18), ("Empty", 19)]
    reader = client.find_class_by_name("golang", source, "Reader")
    assert reader.is_interface
    assert [m.signature for m in reader.methods] == ["Read() T"]
    label = client.find_class_by_name("golang", source, "Label")
    assert [m.signature for m in label.methods] == ["func (label Label) Read() string"]
    assert client.find_class_by_name("golang", source, "Count").content == "type Count = int"
    for name in ("Local", "Closer", "Boxed", "T"):
        assert client.find_class_by_name("golang", source, name) is None


def test_repo_file_dispatch_and_pagination(source):
    context = YasaMcpContext(
        project_path=source.parent, languages=[Language.GO], cache_status=CacheStatusMask.REPO,
    )
    source.with_suffix(".py").write_text("def Read(): pass\n", encoding="utf-8")
    results = asyncio.run(code_search_service.get_function_by_file(
        context, file_path=source.name, detail_level="full", offset=1, max_results=1,
    )).results
    assert len(results) == 1
    assert results[0].function_fqn == "store.Box.Read"
    assert results[0].file_path == source.name
    assert results[0].location.start_line == 18
    assert results[0].content == "func (b *Box[T]) Read() T { return b.value }"
    assert asyncio.run(code_search_service.get_function_by_file(
        context, file_path="store.py",
    )).results == []


@pytest.fixture
def repo(source, monkeypatch):
    rg = shutil.which("rg")
    if not rg:
        pytest.skip("ripgrep required for realtime name and snippet search")

    # The bundled-tool launcher chmods binaries. Leave the system rg untouched.
    def run_rg(binary_path, args, timeout, errors):
        return subprocess.run(
            [binary_path, *args], capture_output=True, text=True, encoding="utf-8",
            errors=errors, timeout=timeout,
        )

    monkeypatch.setattr(command_util, "run_binary", run_rg)
    tool = RipgrepTool(SimpleNamespace(rg_bin=Path(rg)))
    monkeypatch.setattr(realtime_common, "get_runtime", lambda: SimpleNamespace(get_tool=lambda _: tool))
    monkeypatch.chdir(source.parent)
    return YasaMcpContext(
        project_path=Path("."), languages=[Language.GO], cache_status=CacheStatusMask.REPO,
    )


def test_repo_name_type_and_snippet_dispatch(repo):
    by_name = asyncio.run(code_search_service.get_function_by_name(repo, name="NewBox"))
    assert [f.function_fqn for f in by_name.results] == ["store.NewBox"]
    by_fqn = asyncio.run(code_search_service.get_function_by_name(
        repo, name="", function_fqn="store.Box.Read",
    ))
    assert [f.function_fqn for f in by_fqn.results] == ["store.Box.Read"]
    by_type = asyncio.run(code_search_service.get_class_by_name(
        repo, name="Box", include_methods=True,
    ))
    assert [c.class_fqn for c in by_type.results] == ["store.Box"]
    assert [m.name for m in by_type.results[0].methods] == ["Read", "Empty"]
    by_code = asyncio.run(code_search_service.get_function_by_code(repo, code_snippet="return b.value"))
    assert [f.function_fqn for f in by_code.results] == ["store.Box.Read"]
    assert asyncio.run(code_search_service.get_class_by_name(repo, name="Local")).results == []


def test_qualified_queries_respect_receiver_and_package_boundaries(repo):
    Path("other").mkdir()
    Path("other/store.go").write_text(
        "package bookstore\ntype Box struct{}\n", encoding="utf-8",
    )
    Path("mail.go").write_text(
        "package store\ntype MailBox struct{}\nfunc (MailBox) Read() {}\n"
        "func (Box[T]) Close() {}\n", encoding="utf-8",
    )
    funcs = asyncio.run(code_search_service.get_function_by_name(
        repo, name="", function_fqn="Box.Read",
    ))
    assert [f.function_fqn for f in funcs.results] == ["store.Box.Read"]
    types = asyncio.run(code_search_service.get_class_by_name(
        repo, name="", class_fqn="store.Box", include_methods=True,
    ))
    assert [c.class_fqn for c in types.results] == ["store.Box"]
    assert [m.name for m in types.results[0].methods] == ["Read", "Empty"]


def test_package_level_snippet_does_not_match_nearby_function(repo):
    result = asyncio.run(code_search_service.get_function_by_code(repo, code_snippet="var callback"))
    assert result.results == []


def test_navigation_does_not_enable_go_call_resolution(source):
    assert callgraph.realtime_get_call_graph(
        source.parent, "golang", "Read", file_path=source.name, line=18,
    ) == []
    assert callgraph.realtime_get_function_by_call(
        source.parent, "golang", "makeBox()", file_path=source.name, line=16,
    ) == []
    assert callgraph.realtime_get_reference_by_function(source.parent, "golang", "Read") == []
