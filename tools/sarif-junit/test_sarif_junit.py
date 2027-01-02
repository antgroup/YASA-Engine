import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

from sarif_junit import convert


def report(*results):
    return {"version": "2.1.0", "runs": [{"results": list(results)}]}


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.item = {
            "level": "error", "rank": 3, "message": {"text": "检查 <x> & y"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/a&b.js"},
                "region": {"startLine": 12, "snippet": {"text": "private source"}},
            }}],
        }

    def test_yasa_without_rule_id(self):
        xml = convert(report(self.item))
        self.assertNotIn(b"private source", xml)
        case = ET.fromstring(xml).find("testsuite/testcase")
        self.assertIn("src/a&b.js:12", case.get("name"))
        self.assertEqual(case.find("failure").get("message"), "检查 <x> & y")

    def test_multiple_runs_and_repeated_locations(self):
        data = report(self.item, self.item)
        data["runs"].append({"results": [self.item]})
        root = ET.fromstring(convert(data))
        self.assertEqual(root.get("failures"), "3")
        cases = root.findall(".//testcase")
        self.assertEqual(len({(c.get("classname"), c.get("name")) for c in cases}), 3)

    def test_missing_location_and_control_character(self):
        item = {"ruleId": "R", "message": {"text": "a\0b"}}
        root = ET.fromstring(convert(report(item)))
        self.assertEqual(root.find(".//failure").get("message"), "a\ufffdb")
        self.assertIn("R @ unknown location", root.find(".//testcase").get("name"))

    def test_incomplete_reports_rejected(self):
        for data in ({}, {"version": "2.1.0", "runs": [{}]}, report(None),
                     report({"message": {"text": 1}})):
            with self.subTest(data=data), self.assertRaises(ValueError):
                convert(data)

    def cli(self, data, *args):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.json"
            source.write_text(data, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("sarif_junit.py")),
                 str(source), *args], capture_output=True, timeout=10,
            )
            self.assertEqual(source.read_text(encoding="utf-8"), data)
            return result

    def test_no_findings(self):
        result = self.cli(json.dumps(report()), "--fail-on-findings")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(ET.fromstring(result.stdout).get("tests"), "0")

    def test_exit_policy(self):
        data = json.dumps(report(self.item))
        normal = self.cli(data)
        strict = self.cli(data, "--fail-on-findings")
        self.assertEqual((normal.returncode, strict.returncode), (0, 1))
        self.assertEqual(normal.stdout, strict.stdout)

    def test_output_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "out.xml"
            self.assertEqual(self.cli(json.dumps(report()), "-o", dest).returncode, 0)
            before = dest.read_bytes()
            result = self.cli(json.dumps(report(self.item)), "-o", dest)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(dest.read_bytes(), before)

    def test_invalid_json(self):
        result = self.cli("{")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
