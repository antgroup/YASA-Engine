"""Summarize a page of caller references without including source text."""

from collections import defaultdict

from pydantic import BaseModel

from yasa_mcp.service.models import GetFunctionReferenceOutput, YasaMcpResults


class CallerFileSummary(BaseModel):
    file_path: str
    reference_count: int
    lines: list[int]
    callers: list[str]


def summarize_callers(
    page: YasaMcpResults[GetFunctionReferenceOutput],
) -> YasaMcpResults[CallerFileSummary]:
    """Group the current reference page by call site, not caller definition."""
    groups: dict[str, list[GetFunctionReferenceOutput]] = defaultdict(list)
    for ref in page.results:
        groups[ref.call_site.file_path].append(ref)

    files = [
        CallerFileSummary(
            file_path=path,
            reference_count=len(refs),
            lines=sorted({r.call_site.line for r in refs if r.call_site.line > 0}),
            callers=sorted({r.function_fqn for r in refs if r.function_fqn}),
        )
        for path, refs in groups.items()
    ]
    files.sort(key=lambda item: (-item.reference_count, item.file_path))
    return YasaMcpResults[CallerFileSummary](
        results=files, truncated=page.truncated, total_count=len(files),
    )
