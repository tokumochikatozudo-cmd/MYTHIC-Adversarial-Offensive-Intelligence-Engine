"""Offline tests for the MYTHIC defensive findings pipeline."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mythic_defense import SCHEMA_VERSION
from mythic_defense.ast_scanner import scan_python_tree
from mythic_defense.cli import _validate_paths, review_finding, run_assessment
from mythic_defense.models import Evidence, Finding, make_finding
from mythic_defense.normalize import normalize, redact_text, sanitize_raw
from mythic_defense.runner import build_command, execute_scanner


class FindingModelTests(unittest.TestCase):
    def test_finding_id_is_stable_for_same_provenance(self) -> None:
        args = {
            "scanner": "osv-scanner",
            "scanner_version": "2.7.1",
            "rule_id": "CVE-2026-0001",
            "title": "Example advisory",
            "description": "Evidence-backed test",
            "severity": "high",
            "confidence": 0.9,
            "evidence": Evidence(
                kind="dependency", path="requirements.txt", source_id="CVE-2026-0001"
            ),
        }
        first = make_finding(**args)
        second = make_finding(**args)
        self.assertEqual(first.finding_id, second.finding_id)
        self.assertEqual(first.human_review_status, "pending")

    def test_evidence_rejects_absolute_paths_and_invalid_ranges(self) -> None:
        with self.assertRaises(ValueError):
            Evidence(kind="code", path="C:/private/source.py")
        with self.assertRaises(ValueError):
            Evidence(kind="code", path="../outside/source.py")
        with self.assertRaises(ValueError):
            Evidence(kind="code", path="src/a.py", line_start=9, line_end=2)

    def test_finding_validates_confidence_and_severity(self) -> None:
        with self.assertRaises(ValueError):
            Finding(
                "id", "title", "", "high", 1.4, "test", "1", "now", Evidence("unknown")
            )


class RedactionTests(unittest.TestCase):
    def test_common_secret_shapes_are_redacted(self) -> None:
        fake_aws_access_key = "AKIA" + ("0" * 16)
        fake_generic_api_key = "abcdefghijklmnop" + "qrstuvwxyz"
        text = f"AWS={fake_aws_access_key} api_key={fake_generic_api_key}"
        cleaned = redact_text(text)
        self.assertNotIn(fake_aws_access_key, cleaned)
        self.assertNotIn(fake_generic_api_key, cleaned)

    def test_published_aws_fixture_key_is_redacted(self) -> None:
        fake_aws_access_key = "AKIA" + ("0" * 16)
        cleaned = redact_text(f"AWS_ACCESS_KEY_ID={fake_aws_access_key}")
        self.assertNotIn(fake_aws_access_key, cleaned)

    def test_trivy_secret_fields_are_not_persisted(self) -> None:
        cleaned = sanitize_raw({"Match": "super-secret-value", "RuleID": "secret-rule"})
        self.assertEqual(cleaned["Match"], "[REDACTED]")

    def test_raw_code_context_is_omitted_to_prevent_secret_persistence(self) -> None:
        cleaned = sanitize_raw(
            {"Code": {"Lines": [{"Content": "SERVICE_PASSWORD=secret-value"}]}}
        )
        self.assertEqual(cleaned["Code"], "[REDACTED]")


class NormalizerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("print('fixture')", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_semgrep_json_normalizes_code_evidence_and_cwe(self) -> None:
        data = {
            "results": [
                {
                    "check_id": "python.eval",
                    "path": "src/app.py",
                    "start": {"line": 4},
                    "end": {"line": 4},
                    "extra": {
                        "message": "Dynamic evaluation",
                        "severity": "ERROR",
                        "lines": "eval(user_input)",
                        "metadata": {"confidence": "HIGH", "cwe": ["CWE-95"]},
                    },
                }
            ]
        }
        findings = normalize("semgrep", data, self.root, "1.0")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].weakness_ids, ("CWE-95",))
        self.assertEqual(findings[0].evidence.path, "src/app.py")

    def test_sarif_normalizes_rule_level_and_line(self) -> None:
        data = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "test-scanner",
                            "version": "9.0",
                            "rules": [
                                {
                                    "id": "R1",
                                    "shortDescription": {"text": "Rule"},
                                    "properties": {
                                        "security-severity": "8.1",
                                        "tags": ["CWE-79"],
                                    },
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "R1",
                            "level": "error",
                            "message": {"text": "Issue"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.py"},
                                        "region": {"startLine": 7},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        findings = normalize("sarif", data, self.root, "unknown")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].evidence.line_start, 7)
        self.assertEqual(findings[0].weakness_ids, ("CWE-79",))

    def test_osv_json_retains_package_and_fixed_version(self) -> None:
        data = {
            "results": [
                {
                    "source": {"path": str(self.root / "requirements.txt")},
                    "packages": [
                        {
                            "package": {
                                "name": "example",
                                "version": "1.0",
                                "ecosystem": "PyPI",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "CVE-2026-1000",
                                    "summary": "Example issue",
                                    "database_specific": {"severity": "HIGH"},
                                    "affected": [
                                        {"ranges": [{"events": [{"fixed": "1.2"}]}]}
                                    ],
                                    "references": [
                                        {
                                            "url": "https://osv.dev/vulnerability/CVE-2026-1000"
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        findings = normalize("osv", data, self.root, "2.7.1")
        self.assertEqual(findings[0].affected_component, "PyPI:example")
        self.assertEqual(findings[0].fixed_version, "1.2")
        self.assertEqual(findings[0].severity, "high")

    def test_osv_normalizes_advisory_alias_and_ignores_git_commit_as_fixed_version(
        self,
    ) -> None:
        data = {
            "results": [
                {
                    "source": {"path": "requirements.txt"},
                    "packages": [
                        {
                            "package": {
                                "name": "example",
                                "version": "1.0",
                                "ecosystem": "PyPI",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "PYSEC-1",
                                    "aliases": ["CVE-2026-1234"],
                                    "affected": [
                                        {
                                            "ranges": [
                                                {
                                                    "type": "GIT",
                                                    "events": [
                                                        {"fixed": "abcdef123456"}
                                                    ],
                                                },
                                                {
                                                    "type": "ECOSYSTEM",
                                                    "events": [{"fixed": "1.2.0"}],
                                                },
                                            ]
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        findings = normalize("osv", data, self.root, "2.7.1")
        self.assertEqual(findings[0].evidence.source_id, "CVE-2026-1234")
        self.assertEqual(findings[0].fixed_version, "1.2.0")

    def test_osv_uses_package_group_max_severity_when_vulnerability_lacks_database_severity(
        self,
    ) -> None:
        data = {
            "results": [
                {
                    "source": {"path": "requirements.txt"},
                    "packages": [
                        {
                            "package": {
                                "name": "example",
                                "version": "1.0",
                                "ecosystem": "PyPI",
                            },
                            "groups": [
                                {
                                    "ids": ["PYSEC-1"],
                                    "aliases": ["CVE-2026-1234"],
                                    "max_severity": "7.5",
                                }
                            ],
                            "vulnerabilities": [
                                {"id": "PYSEC-1", "summary": "Example issue"}
                            ],
                        }
                    ],
                }
            ]
        }
        findings = normalize("osv", data, self.root, "2.7.1")
        self.assertEqual(findings[0].severity, "high")

    def test_trivy_does_not_store_secret_match_or_snippet(self) -> None:
        data = {
            "Results": [
                {
                    "Target": "src/app.py",
                    "Secrets": [
                        {
                            "RuleID": "generic-secret",
                            "Title": "Secret detected",
                            "Severity": "HIGH",
                            "StartLine": 2,
                            "Match": "DO_NOT_PERSIST_THIS",
                        }
                    ],
                }
            ]
        }
        findings = normalize("trivy", data, self.root, "0.0")
        self.assertEqual(findings[0].evidence.kind, "secret")
        self.assertIsNone(findings[0].evidence.snippet)
        self.assertNotIn("DO_NOT_PERSIST_THIS", json.dumps(findings[0].to_dict()))

    def test_paths_outside_workspace_are_not_disclosed(self) -> None:
        data = {
            "results": [
                {
                    "check_id": "x",
                    "path": "../outside/secret.py",
                    "extra": {"message": "Issue", "severity": "WARNING"},
                }
            ]
        }
        findings = normalize("semgrep", data, self.root, "1")
        self.assertIsNone(findings[0].evidence.path)

    def test_absolute_scanner_path_inside_workspace_is_made_relative(self) -> None:
        data = {
            "results": [
                {
                    "check_id": "python.eval",
                    "path": str(self.root / "src" / "app.py"),
                    "extra": {"message": "Issue", "severity": "ERROR"},
                }
            ]
        }
        findings = normalize("semgrep", data, self.root, "1")
        self.assertEqual(findings[0].evidence.path, "src/app.py")


class ScannerBoundaryTests(unittest.TestCase):
    def test_scanner_commands_are_shell_free_and_offline(self) -> None:
        root = Path("C:/local/repo")
        rules = Path("C:/mythic/rules.yml")
        osv = build_command("osv", "osv-scanner.exe", root, rules)
        trivy = build_command("trivy", "trivy.exe", root, rules)
        self.assertIn("--offline", osv)
        self.assertIn("--x-exclude", osv)
        self.assertIn("--skip-db-update", trivy)
        self.assertIn("--offline-scan", trivy)
        self.assertEqual(osv[0], "osv-scanner.exe")

    def test_report_output_cannot_be_created_inside_scanned_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                _validate_paths(str(root), str(root / "reports"))

    def test_unc_workspace_paths_are_rejected_before_resolution(self) -> None:
        with self.assertRaises(ValueError):
            _validate_paths(r"\\server\share", None)

    def test_unc_report_paths_are_rejected_before_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            _validate_paths(directory, r"\\server\share\reports")

    def test_trivy_nonzero_exit_is_an_error_even_with_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            completed = SimpleNamespace(
                stdout=json.dumps({"Results": []}),
                stderr="scanner runtime error",
                returncode=1,
            )
            with (
                patch("mythic_defense.runner.tool_path", return_value="trivy.exe"),
                patch("mythic_defense.runner.tool_version", return_value="0.77.0"),
                patch("mythic_defense.runner.subprocess.run", return_value=completed),
            ):
                result = execute_scanner("trivy", Path(directory), timeout=30)
            self.assertEqual(result["status"], "error")

    def test_osv_exit_one_is_accepted_for_findings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            completed = SimpleNamespace(
                stdout=json.dumps({"results": []}), stderr="", returncode=1
            )
            with (
                patch(
                    "mythic_defense.runner.tool_path", return_value="osv-scanner.exe"
                ),
                patch("mythic_defense.runner.tool_version", return_value="2.7.1"),
                patch("mythic_defense.runner.subprocess.run", return_value=completed),
            ):
                result = execute_scanner("osv", Path(directory), timeout=30)
            self.assertEqual(result["status"], "completed")


class PythonAstScannerTests(unittest.TestCase):
    def test_python_ast_rules_detect_reviewable_patterns_without_execution(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.py").write_text(
                "import pickle\nimport requests\nimport subprocess\n"
                "eval('2 + 2')\n"
                "subprocess.run('echo safe', shell=True)\n"
                "requests.get('https://example.invalid', verify=False)\n"
                "pickle.loads(b'data')\n",
                encoding="utf-8",
            )
            (root / ".venv").mkdir()
            (root / ".venv" / "ignored.py").write_text(
                "eval('ignored')", encoding="utf-8"
            )
            result = scan_python_tree(root)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["scanned_files"], 1)
            self.assertEqual(
                {finding["evidence"]["source_id"] for finding in result["findings"]},
                {
                    "PY-DYNAMIC-EVAL",
                    "PY-SUBPROCESS-SHELL-TRUE",
                    "PY-TLS-VERIFY-FALSE",
                    "PY-UNSAFE-PICKLE",
                },
            )


class HumanReviewTests(unittest.TestCase):
    def test_review_updates_exports_and_appends_audit_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report_dir = Path(directory)
            finding = {
                "finding_id": "MYTHIC-123",
                "title": "Example finding",
                "description": "Evidence-backed test",
                "severity": "high",
                "confidence": 0.9,
                "scanner": "unit-test",
                "scanner_version": "1.0",
                "evidence": {"path": "src/app.py", "line_start": 4},
                "verification_status": "not_verified",
                "human_review_status": "pending",
                "references": [],
            }
            report = {
                "schema_version": SCHEMA_VERSION,
                "scan_id": "scan-123",
                "generated_at": "2026-12-16T00:00:00+00:00",
                "project_label": "fixture",
                "analysis_mode": "local_read_only",
                "summary": {"finding_count": 1, "severity_counts": {"high": 1}},
                "scanners": [
                    {
                        "scanner": "unit-test",
                        "status": "completed",
                        "findings": [finding],
                    }
                ],
                "findings": [finding.copy()],
                "review_history": [],
            }
            report_path = report_dir / "report.json"
            findings_path = report_dir / "findings.json"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            findings_path.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "scan_id": "scan-123",
                        "findings": [finding.copy()],
                    }
                ),
                encoding="utf-8",
            )

            result = review_finding(
                str(report_path),
                "MYTHIC-123",
                "accepted",
                "reproduced",
                "Reviewed and reproduced in the local fixture.",
            )

            updated_report = json.loads(report_path.read_text(encoding="utf-8"))
            updated_findings = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(result, report_dir.resolve())
            self.assertEqual(
                updated_report["findings"][0]["human_review_status"], "accepted"
            )
            self.assertEqual(
                updated_report["findings"][0]["verification_status"], "reproduced"
            )
            self.assertEqual(
                updated_findings["findings"][0]["human_review_status"], "accepted"
            )
            self.assertEqual(len(updated_report["review_history"]), 1)
            self.assertIn(
                "reproduced", (report_dir / "report.md").read_text(encoding="utf-8")
            )

    def test_review_rejects_unknown_finding_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report_dir = Path(directory)
            report = {
                "schema_version": SCHEMA_VERSION,
                "scan_id": "scan-empty",
                "findings": [],
                "review_history": [],
            }
            (report_dir / "report.json").write_text(
                json.dumps(report), encoding="utf-8"
            )
            (report_dir / "findings.json").write_text(
                json.dumps({"scan_id": "scan-empty", "findings": []}), encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                review_finding(str(report_dir / "report.json"), "MISSING", "accepted")


class ReportProvenanceTests(unittest.TestCase):
    def test_redacted_raw_artifact_has_a_verified_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            target = parent / "target"
            target.mkdir()
            output = parent / "reports"
            scanner_result = {
                "scanner": "python-ast",
                "status": "completed",
                "version": "test",
                "findings": [],
                "raw": {"scanner": "fixture", "parsed_files": 3},
            }
            with patch(
                "mythic_defense.cli.execute_scanner", return_value=scanner_result.copy()
            ):
                status, report_dir, report = run_assessment(
                    str(target), str(output), scanners=("python-ast",)
                )
            artifact = report_dir / "raw" / "python-ast.redacted.json"
            expected = hashlib.sha256(artifact.read_bytes()).hexdigest()
            self.assertEqual(status, 0)
            self.assertEqual(report["scanners"][0]["artifact_sha256"], expected)


if __name__ == "__main__":
    unittest.main()
