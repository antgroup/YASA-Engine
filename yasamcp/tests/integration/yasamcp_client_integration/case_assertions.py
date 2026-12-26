"""Checks shared by the CLI and MCP integration tests."""

import json

from .config import IntegrationCase


def check_result_contract(actual: object, expected: object, case_id: str) -> bool:
    """Return False for snapshots so each runner keeps its own comparison rules."""
    if not isinstance(expected, dict) or "$assertions" not in expected:
        return False

    rules = expected["$assertions"]
    if not isinstance(rules, dict):
        raise AssertionError(f"{case_id}: $assertions must be an object")
    if not rules:
        raise AssertionError(f"{case_id}: $assertions must not be empty")
    unknown = rules.keys() - {"min_results", "max_results", "all_results"}
    if unknown:
        raise AssertionError(f"{case_id}: unsupported assertion keys: {sorted(unknown)}")
    if "min_results" not in rules:
        raise AssertionError(f"{case_id}: min_results is required")
    minimum = rules["min_results"]
    if type(minimum) is not int or minimum < 1:
        raise AssertionError(f"{case_id}: min_results must be >= 1 and an integer")
    maximum = rules.get("max_results")
    if "max_results" in rules and (type(maximum) is not int or maximum < minimum):
        raise AssertionError(f"{case_id}: max_results must be an integer >= min_results")
    fields = rules.get("all_results", {})
    if "all_results" in rules and (not isinstance(fields, dict) or not fields):
        raise AssertionError(f"{case_id}: all_results must be a non-empty object")

    rows = actual.get("results") if isinstance(actual, dict) else actual
    if not isinstance(rows, list):
        raise AssertionError(f"{case_id}: expected a list of results")
    if len(rows) < minimum:
        raise AssertionError(f"{case_id}: result_count={len(rows)}, expected >= {minimum}")
    if maximum is not None and len(rows) > maximum:
        raise AssertionError(f"{case_id}: result_count={len(rows)}, expected <= {maximum}")
    for index, row in enumerate(rows):
        for key, value in fields.items():
            path = f"{case_id}: results[{index}].{key}"
            if not isinstance(row, dict) or key not in row:
                raise AssertionError(f"{path} is missing")
            if row[key] != value:
                raise AssertionError(f"{path}: expected {value!r}, got {row[key]!r}")
    return True


def _is_nonempty(result: object) -> bool:
    if isinstance(result, dict):
        for key in ("results", "items", "data"):
            if result.get(key) is not None:
                return bool(result[key])
    return bool(result)


def _normalize(value: object) -> object:
    if isinstance(value, dict) and "results" in value:
        return sorted(value["results"], key=lambda row: json.dumps(row, ensure_ascii=False, sort_keys=True, default=str))
    return value


def check_cli_result(case: IntegrationCase, result: object, *, update_snapshots: bool) -> None:
    path = case.expected_file
    exists = path.exists()
    expected = None
    if exists:
        try:
            expected = json.loads(path.read_text("utf-8"))
        except json.JSONDecodeError:
            if not update_snapshots:
                raise

    # A snapshot refresh must leave hand-written rules intact.
    if check_result_contract(result, expected, case.id):
        return
    if update_snapshots or (not exists and _is_nonempty(result)):
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        return
    if not _is_nonempty(expected):
        return
    assert _is_nonempty(result), f"{case.id}: expected a non-empty result"
    assert _normalize(result) == _normalize(expected), f"{case.id}: result differs from {path.name}"
