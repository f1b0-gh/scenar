"""Exercise source continuity on public XML and check pair membership separately."""

import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_dataset_audit import process, write_native


def logon(kind, source, user="operator01", second=10):
    return process(
        id=str(second),
        source="security",
        event_id=4624,
        time=f"2026-01-01T12:01:{second:02}Z",
        data={"LogonType": kind, "IpAddress": source, "TargetUserName": user},
    )


def check(export, *args):
    return subprocess.run(
        [
            sys.executable,
            str(Path(__file__).parents[1] / "tools/check_paired_export.py"),
            str(export),
            *args,
        ],
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize(
    "source, prior, accepted",
    [
        ("::ffff:10.44.10.21", "10.44.20.10", True),
        ("10.44.20.10", "10.44.20.10", False),
        ("10.44.10.21", "10.44.10.21", False),
        ("10.44.10.21", None, False),
        (None, "10.44.20.10", False),
    ],
)
def test_paired_export_checks_prior_source_for_the_rdp_actor(tmp_path, source, prior, accepted):
    write_native(
        tmp_path / "first", rows=[logon("3", "10.44.20.10"), logon("10", "10.44.10.21", second=30)]
    )
    rows = [
        logon("3", "10.44.20.10", "operator02", 20),
        logon("3", "10.44.20.10", second=40),
    ]
    if source:
        rows.append(logon("10", source, second=30))
    if prior:
        rows.append(logon("3", prior))
    write_native(tmp_path / "second", rows=rows)
    result = check(tmp_path)
    if accepted:
        assert result.returncode == 0, result.stderr
        assert "50%" in result.stdout
    else:
        assert result.returncode != 0 and "RDP" in result.stderr


def test_single_export_cannot_establish_a_pair(tmp_path):
    write_native(
        tmp_path / "first", rows=[logon("3", "10.44.20.10"), logon("10", "10.44.10.21", second=30)]
    )
    assert check(tmp_path).returncode != 0


@pytest.mark.parametrize("different_background", [False, True])
def test_verified_pair_checks_all_exported_telemetry(tmp_path, monkeypatch, different_background):
    from scenar.storage import export_public
    from tests.test_datasets import observed_dataset

    first = [process(), logon("3", "10.44.20.10"), logon("10", "10.44.10.21", second=30)]
    second = first.copy()
    if different_background:
        second.append(logon("3", "10.44.10.21", "operator02", 15))
    run, _, report = observed_dataset(tmp_path, monkeypatch, records=iter([first, second]))
    assert report["qualified"] == 2
    assert report["distinct_native_captures"] == (2 if different_background else 1)
    export = tmp_path / "export"
    export_public(run, export)
    result = check(export, "--run", run)
    if different_background:
        assert result.returncode != 0 and "telemetry differs" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    assert "50%" in result.stdout
    next(export.rglob("windows_event_security.xml")).write_text("<Events/>")
    assert check(export, "--run", run).returncode != 0


def test_signal_rules_read_only_the_matched_public_session(tmp_path):
    from tools.check_paired_export import signal_rules

    rdp = logon("10", "10.44.20.10", second=30)
    rdp["data"]["TargetLogonId"] = "0x10"
    shell = process(
        time="2026-01-01T12:01:50Z",
        data={
            "LogonId": "16",
            "Image": r"C:\Windows\System32\cmd.exe",
            "CommandLine": "cmd.exe /q",
        },
    )
    other = process(data={**shell["data"], "LogonId": "0x11", "CommandLine": "cmd.exe /d"})
    rows = [logon("3", "10.44.10.21"), logon("3", "10.44.20.10", "operator02", 20), rdp, other]
    write_native(tmp_path / "ok", rows=[*rows, shell])
    assert signal_rules(tmp_path / "ok") == {
        "source_changed": True,
        "autorun_disabled": False,
        "recent_logon": True,
        "majority": True,
    }
    write_native(tmp_path / "missing", rows=rows)
    with pytest.raises(ValueError, match="shell"):
        signal_rules(tmp_path / "missing")
