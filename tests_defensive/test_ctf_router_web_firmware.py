from __future__ import annotations

import json
from pathlib import Path

import pytest

from mythic_brain import ctf_router_web_firmware as firmware


def _fixture_paths(tmp_path: Path) -> dict[str, Path]:
    rootfs = bytearray(2048)
    rootfs[1080:1082] = b"\x53\xef"
    dtb = bytes.fromhex("d00dfeed") + b"device-tree-fixture"
    values = {
        "router_web.zip": b"zip-fixture",
        "router_web/rootfs.ext2": bytes(rootfs),
        "router_web/versatile-pb.dtb": dtb,
        "router_web/zImage": b"kernel-fixture",
        "router_web/run.sh": b"#!/bin/sh\nqemu-system-arm -M versatilepb\n",
    }
    paths = {}
    for name, raw in values.items():
        path = tmp_path / name.replace("/", "_")
        path.write_bytes(raw)
        paths[name] = path
    return paths


def _fake_debugfs(_image: Path, command: str) -> str:
    if command == "ls -l /opt/router-web-panel":
        return (
            "debugfs 1.47.2\n"
            "  208 100755 (1) 0 0 97 2024-11-06 run.sh\n"
            "  209 100640 (1) 0 0 24 2024-11-06 flag.txt\n"
            "  210 40755 (2) 0 0 1024 2024-11-06 templates\n"
        )
    if command == "ls -l /opt/router-web-panel/templates":
        return (
            "debugfs 1.47.2\n"
            "  211 100644 (1) 0 0 120 2024-11-06 admin.mustache\n"
        )
    if command == "ls -l /opt/router-management":
        return (
            "debugfs 1.47.2\n"
            "  212 100644 (1) 0 0 88 2024-11-06 config.cfg\n"
        )
    if command == "cat /opt/router-web-panel/run.sh":
        return "debugfs 1.47.2\n#!/bin/sh\necho ready\n"
    if command == "cat /opt/router-web-panel/templates/admin.mustache":
        return "debugfs 1.47.2\n<div>{{{user_content}}}</div>\n"
    if command == "cat /opt/router-management/config.cfg":
        return "debugfs 1.47.2\nPassword = HTB{LOCAL_ONLY_FIXTURE}\nPORT = 1337\n"
    raise AssertionError(f"unexpected debugfs command: {command}")


def test_directory_parser_accepts_only_regular_safe_names():
    output = (
        "debugfs 1.47.2\n"
        "  1 100644 (1) 0 0 10 date good.cfg\n"
        "  2 120777 (1) 0 0 10 date link.cfg\n"
        "  3 40755 (2) 0 0 10 date folder\n"
        "  4 100644 (1) 0 0 10 date ../escape.cfg\n"
    )
    assert firmware._directory_files(output) == [("good.cfg", 100644)]


def test_debugfs_command_allowlist_rejects_command_chaining(tmp_path):
    with pytest.raises(firmware.RouterWebFirmwareError, match="allowlist"):
        firmware._run_debugfs(tmp_path / "rootfs.ext2", "cat /etc/passwd; id")
    with pytest.raises(firmware.RouterWebFirmwareError, match="allowlist"):
        firmware._run_debugfs(
            tmp_path / "rootfs.ext2", "cat /opt/router-web-panel/../etc/passwd"
        )


def test_redaction_removes_credentials_and_local_flag_tokens():
    source = "Password = HTB{NOT_A_REMOTE_FLAG}\nSSID = test\n"
    result = firmware._redact_text(source)
    assert "NOT_A_REMOTE_FLAG" not in result
    assert "Password = [REDACTED]" in result
    assert "SSID = test" in result


def test_structural_observations_keep_config_values_out_of_reports():
    config = "[DEVICE]\nSSID = lab\nPassword = HTB{SECRET}\n[NETWORK]\nPORT = 1337\n"
    observed = firmware._text_observations("config.cfg", config)
    assert observed["config_sections"] == ["DEVICE", "NETWORK"]
    assert observed["config_keys"] == ["PORT", "Password", "SSID"]
    assert observed["sensitive_setting_names"] == ["Password"]
    assert "HTB{SECRET}" not in json.dumps(observed)

    shell = "#!/bin/sh\nEXTRA_ARGS=\"\"\nwhile [ \"$1\" ]; do\nexec qemu-system-arm -M versatilepb\n"
    shell_observed = firmware._text_observations("run.sh", shell)
    assert shell_observed["shell_command_names"] == ["qemu-system-arm"]


def test_analysis_and_independent_verification_are_provenance_bound(
    monkeypatch, tmp_path
):
    paths = _fixture_paths(tmp_path)
    intake = {"integrity_sha256": "a" * 64}
    preview = {"integrity_sha256": "b" * 64}
    monkeypatch.setattr(
        firmware,
        "_verified_inputs",
        lambda _intake, _preview: (intake, preview, paths),
    )
    monkeypatch.setattr(firmware, "_analysis_root", lambda: tmp_path / "analysis")
    commands: list[str] = []

    def runner(image: Path, command: str) -> str:
        commands.append(command)
        return _fake_debugfs(image, command)

    result = firmware.analyze_router_web_firmware(
        "intake-test", planning_preview_id="preview-test", debugfs_runner=runner
    )
    assert result["status"] == "analysis_preserved"
    assert result["files_inspected"] == 3
    assert "cat /opt/router-web-panel/flag.txt" not in commands
    assert not any("flag.txt" in command and command.startswith("cat ") for command in commands)

    report_path = Path(result["report_path"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["policy"] == {
        "network_access": False,
        "code_execution": False,
        "source_mutation": False,
        "flag_file_access": False,
    }
    assert report["filesystem"]["flag_files_read"] is False
    assert any(
        finding["rule_id"] == "MUSTACHE_UNESCAPED_OUTPUT"
        for finding in report["findings"]
    )
    assert next(
        finding["line"]
        for finding in report["findings"]
        if finding["rule_id"] == "MUSTACHE_UNESCAPED_OUTPUT"
    ) == 1
    config_record = next(
        item
        for item in report["filesystem"]["files"]
        if item["path"].endswith("config.cfg")
    )
    assert "Password" in config_record["structural_observations"][
        "sensitive_setting_names"
    ]
    assert "LOCAL_ONLY_FIXTURE" not in json.dumps(
        config_record["structural_observations"]
    )
    serialized = json.dumps(report)
    assert "LOCAL_ONLY_FIXTURE" not in serialized
    assert "Password =" not in serialized

    verified = firmware.verify_router_web_firmware_analysis(result["run_id"])
    assert verified["status"] == "verified_static_analysis"
    assert verified["source_artifacts_valid"] is True
    assert verified["event_chain_valid"] is True
    assert verified["remote_challenge_solved"] is False


def test_report_tampering_is_detected(monkeypatch, tmp_path):
    paths = _fixture_paths(tmp_path)
    monkeypatch.setattr(
        firmware,
        "_verified_inputs",
        lambda _intake, _preview: (
            {"integrity_sha256": "a" * 64},
            {"integrity_sha256": "b" * 64},
            paths,
        ),
    )
    monkeypatch.setattr(firmware, "_analysis_root", lambda: tmp_path / "analysis")
    result = firmware.analyze_router_web_firmware(
        "intake-test",
        planning_preview_id="preview-test",
        debugfs_runner=_fake_debugfs,
    )
    report_path = Path(result["report_path"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["findings"].append({"rule_id": "FABRICATED"})
    report_path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(firmware.RouterWebFirmwareError, match="integrity"):
        firmware.verify_router_web_firmware_analysis(result["run_id"])

