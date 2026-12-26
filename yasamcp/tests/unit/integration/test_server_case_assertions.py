import json

import pytest

from tests.integration.yasamcp_client_integration.case_assertions import check_cli_result, check_result_contract
from tests.integration.yasamcp_client_integration.config import IntegrationConfig


def _cross_app_expected() -> dict[str, object]:
    """返回跨应用 case 共用的稳定验收契约。"""
    return {
        "$assertions": {
            "min_results": 1,
            "max_results": 10,
            "all_results": {"callType": "remote"},
        }
    }


def test_semantic_expected_accepts_non_empty_remote_results() -> None:
    result = {
        "results": [{"function_fqn": "example.ServiceImpl.query", "callType": "remote"}],
        "truncated": False,
        "total_count": 1,
    }

    assert check_result_contract(result, _cross_app_expected(), "rpc_query") is True


def test_semantic_expected_rejects_empty_results() -> None:
    result = {"results": [], "truncated": False, "total_count": 0}

    with pytest.raises(AssertionError, match=r"result_count=0, expected >= 1"):
        check_result_contract(result, _cross_app_expected(), "rpc_query")


def test_semantic_expected_rejects_local_fallback_results() -> None:
    result = {"results": [{"function_fqn": "example.Client.query", "callType": "local"}]}

    with pytest.raises(AssertionError, match=r"results\[0\]\.callType"):
        check_result_contract(result, _cross_app_expected(), "rpc_query")


def test_semantic_expected_leaves_snapshot_format_unchanged() -> None:
    snapshot = [{"function_fqn": "example.ServiceImpl.query"}]

    assert check_result_contract(snapshot, snapshot, "ordinary_case") is False


def test_semantic_expected_rejects_unknown_contract_fields() -> None:
    expected = {"$assertions": {"min_results": 1, "unsupported": True}}

    with pytest.raises(AssertionError, match="unsupported assertion keys"):
        check_result_contract([{"callType": "remote"}], expected, "rpc_query")


@pytest.mark.parametrize(
    ("assertions", "error"),
    [
        ({}, "must not be empty"),
        ({"max_results": 10}, "min_results is required"),
        ({"min_results": 0}, "min_results must be >= 1"),
    ],
)
def test_semantic_expected_cannot_silently_accept_empty_results(
    assertions: dict[str, object],
    error: str,
) -> None:
    with pytest.raises(AssertionError, match=error):
        check_result_contract([], {"$assertions": assertions}, "rpc_query")


def test_semantic_expected_accepts_a_list_at_the_upper_bound() -> None:
    rows = [{"callType": "remote"} for _ in range(10)]
    assert check_result_contract(rows, _cross_app_expected(), "rpc_query") is True


def test_semantic_expected_rejects_too_many_results() -> None:
    rows = [{"callType": "remote"} for _ in range(11)]
    with pytest.raises(AssertionError, match="result_count=11, expected <= 10"):
        check_result_contract(rows, _cross_app_expected(), "rpc_query")


def test_semantic_expected_checks_every_row() -> None:
    result = {"results": [{"callType": "remote"}, {"function_fqn": "example.Client.query"}]}
    with pytest.raises(AssertionError, match=r"rpc_query: results\[1\]\.callType"):
        check_result_contract(result, _cross_app_expected(), "rpc_query")


def test_semantic_expected_requires_a_result_list() -> None:
    with pytest.raises(AssertionError, match="expected a list of results"):
        check_result_contract({"total_count": 1}, _cross_app_expected(), "rpc_query")


@pytest.mark.parametrize(
    ("rules", "error"),
    [
        ({"min_results": True}, "min_results"),
        ({"min_results": 2, "max_results": 1}, "max_results"),
        ({"min_results": 1, "all_results": ["callType"]}, "all_results"),
    ],
)
def test_semantic_expected_rejects_invalid_rules(rules, error) -> None:
    with pytest.raises(AssertionError, match=error):
        check_result_contract([{"callType": "remote"}], {"$assertions": rules}, "rpc_query")


@pytest.fixture
def case_config(tmp_path, monkeypatch) -> IntegrationConfig:
    monkeypatch.setenv("YASA_CASE_ROOTS", "xast")
    monkeypatch.delenv("YASA_INCLUDE_CROSS_APP", raising=False)
    config = IntegrationConfig()
    config.dataset_dir = tmp_path / "dataset"
    (config.dataset_dir / "java/demo").mkdir(parents=True)
    cases = tmp_path / "cases"
    config.cases_roots = [("xast", cases)]
    for tool, name in [
        ("get_function_by_call", "lookup"),
        ("get_function_by_call", "rpc_query"),
        ("get_function_by_name", "rpc_other"),
    ]:
        path = cases / "java/demo" / tool / f"{name}_input.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"arguments": {}}', encoding="utf-8")
    return config


def test_default_discovery_excludes_rpc_cases(case_config) -> None:
    assert [case.case for case in case_config.discover_cases()] == ["lookup"]


def test_only_rpc_call_cases_get_the_cross_app_marker(case_config) -> None:
    case_config.include_cross_app = True
    params = case_config.cli_params()
    assert {param.id: [mark.name for mark in param.marks] for param in params} == {
        "java/demo/get_function_by_call/lookup": [],
        "java/demo/get_function_by_call/rpc_query": ["cross_app"],
    }


def test_snapshot_refresh_preserves_and_checks_manual_rules(case_config) -> None:
    case_config.include_cross_app = True
    case = next(c for c in case_config.discover_cases() if c.case == "rpc_query")
    rules = json.dumps(_cross_app_expected())
    case.expected_file.write_text(rules, encoding="utf-8")

    check_cli_result(case, [{"callType": "remote"}], update_snapshots=True)
    with pytest.raises(AssertionError, match=r"results\[0\]\.callType"):
        check_cli_result(case, [{"callType": "local"}], update_snapshots=True)
    assert case.expected_file.read_text("utf-8") == rules


def test_regular_snapshot_still_compares_and_updates(case_config) -> None:
    (case,) = case_config.discover_cases()
    case.expected_file.write_text('{"results": [1, 2]}', encoding="utf-8")
    check_cli_result(case, {"results": [2, 1]}, update_snapshots=False)
    with pytest.raises(AssertionError):
        check_cli_result(case, {"results": [3]}, update_snapshots=False)
    check_cli_result(case, {"results": [3]}, update_snapshots=True)
    assert json.loads(case.expected_file.read_text("utf-8")) == {"results": [3]}
