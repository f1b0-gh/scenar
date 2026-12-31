"""Verify RDP admission against the authentication event, including handshake delays."""

import json

import pytest

from scenar.evaluation import audit


def instant(second):
    return f"2024-05-27T12:04:{second:02}Z"


def admission():
    return {
        "kind": "logon",
        "section": "storyline",
        "storyline_id": "remote",
        "intent_id": "intent",
        "time": instant(44),
        "facts": {
            "dst_host": {"fqdn": "fs.example"},
            "auth": {
                "logon_type": 10,
                "logon_id": "0x12",
                "username": "admin",
                "source_ip": "10.44.10.24",
                "result": "success",
            },
        },
    }


def check(tmp_path, ledger, *, native_time=44, schema=5):
    contract = {
        "actor": r"OFFICE\admin",
        "target_host": "fs.example",
        "source_ip": "10.44.10.24",
        "as_of": instant(59),
        "max_source_time_skew_seconds": 5,
        "required_record_ids": ["remote#0", "discover#0", "archive#0"],
        "required_commands": ["dir", "archive"],
        "archive_path": "job.zip",
    }
    truth = {
        "schema_version": schema,
        "events": [
            {
                "record_id": "remote#0",
                "kind": "rdp_session",
                "emitted": True,
                "time": instant(38),
                "storyline_id": "remote",
                "intent_id": "intent",
            },
            {
                "record_id": "discover#0",
                "kind": "process",
                "emitted": True,
                "time": instant(52),
                "attributes": {"pid": 12},
            },
            {
                "record_id": "archive#0",
                "kind": "process",
                "emitted": True,
                "time": instant(55),
                "attributes": {"pid": 13},
            },
        ],
    }

    def row(id, event, second, **data):
        return {
            "source": "security" if event == 4624 else "sysmon",
            "event_id": event,
            "id": id,
            "host": "fs.example",
            "time": instant(second),
            "data": data,
        }

    rows = [
        row(
            "a",
            4624,
            native_time,
            TargetUserName="admin",
            TargetDomainName="OFFICE",
            LogonType="10",
            TargetLogonId="0x12",
            IpAddress="::ffff:10.44.10.24",
        ),
        row("b", 1, 52, User=contract["actor"], LogonId="18", ProcessId="12", CommandLine="dir"),
        row(
            "c",
            1,
            55,
            User=contract["actor"],
            LogonId="18",
            ProcessId="13",
            CommandLine="archive",
            ProcessGuid="archive-guid",
        ),
        row("d", 11, 56, TargetFilename="job.zip", ProcessGuid="archive-guid"),
    ]
    if ledger is not None:
        (tmp_path / "GROUND_TRUTH_EVENTS.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in ledger)
        )
    return audit.verify(truth, rows, contract, logons=audit.read_logons(tmp_path))


def test_admission_occurs_after_connection_start(tmp_path):
    assert check(tmp_path, [admission()])["eligible"]
    assert not check(tmp_path, [admission()], native_time=50)["eligible"]


@pytest.mark.parametrize(
    "change", ["absent", "missing", "duplicate", "intent", "id", "user", "host", "ip"]
)
def test_cannot_substitute_a_different_admission(tmp_path, change):
    event = admission()
    ledger = [event]
    if change == "absent":
        ledger = None
    elif change == "missing":
        ledger = []
    elif change == "duplicate":
        ledger.append(event)
    elif change == "intent":
        event["intent_id"] = "elsewhere"
    elif change == "id":
        event["facts"]["auth"]["logon_id"] = "0x13"
    elif change == "user":
        event["facts"]["auth"]["username"] = "other"
    elif change == "host":
        event["facts"]["dst_host"]["fqdn"] = "other.example"
    elif change == "ip":
        event["facts"]["auth"]["source_ip"] = "10.44.10.25"
    assert not check(tmp_path, ledger, native_time=42)["eligible"]


def test_legacy_truth_without_occurrences_retains_the_original_skew_check(tmp_path):
    assert check(tmp_path, None, native_time=42, schema=1)["eligible"]
    assert not check(tmp_path, None, native_time=44, schema=1)["eligible"]
