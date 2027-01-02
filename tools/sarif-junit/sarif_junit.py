"""Convert a saved YASA SARIF report into JUnit XML for CI."""

import argparse
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree as ET


def clean(value):
    # XML 1.0 excludes most control characters and unpaired surrogates.
    return re.sub(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "\ufffd", value)


def field(obj, name, default=""):
    value = obj.get(name, default)
    if not isinstance(value, str):
        raise ValueError(f"Expected text for {name}")
    return clean(value)


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected an object in SARIF report")
    return value


def convert(report):
    runs = mapping(report).get("runs")
    if report.get("version") != "2.1.0" or not isinstance(runs, list) or not runs:
        raise ValueError("Expected SARIF 2.1.0 with at least one run")
    root = ET.Element("testsuites", name="YASA")
    total = 0
    for i, run in enumerate(runs, 1):
        results = mapping(run).get("results")
        if not isinstance(results, list):
            raise ValueError(f"Run {i} requires a results array")
        count = str(len(results))
        group = f"YASA run {i}"
        suite = ET.SubElement(root, "testsuite", name=group, tests=count,
                              failures=count, errors="0", skipped="0", time="0")
        for j, result in enumerate(results, 1):
            rule = field(mapping(result), "ruleId") or "YASA"
            level = field(result, "level", "warning")
            message = field(mapping(result.get("message")), "text") or rule
            locations = result.get("locations", [])
            if not isinstance(locations, list):
                raise ValueError("Expected a locations array")
            first = mapping(locations[0]) if locations else {}
            physical = mapping(first.get("physicalLocation", {}))
            uri = field(mapping(physical.get("artifactLocation", {})), "uri")
            line = mapping(physical.get("region", {})).get("startLine")
            where = uri or "unknown location"
            if type(line) is int and line > 0:
                where += f":{line}"
            case = ET.SubElement(suite, "testcase", classname=group, time="0",
                                 name=f"{rule} @ {where} [{j}]")
            failure = ET.SubElement(case, "failure", type=level, message=message)
            failure.text = f"{where}\n{message}"
        total += len(results)
    root.attrib.update(tests=str(total), failures=str(total), errors="0", time="0")
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("-o", "--output", type=Path, help="New XML file (default stdout)")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="Exit 1 after writing a report with findings")
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_bytes())
        xml = convert(report)
        if args.output:
            with args.output.open("xb") as target:
                target.write(xml)
        else:
            sys.stdout.buffer.write(xml)
            sys.stdout.buffer.flush()
    except (OSError, ValueError, RecursionError) as error:
        parser.error(str(error))
    return int(args.fail_on_findings and any(run["results"] for run in report["runs"]))


if __name__ == "__main__":
    sys.exit(main())
