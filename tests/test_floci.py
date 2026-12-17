"""Scenar AWS experiments and their public evidence boundary."""

import hashlib
import json
import os
from pathlib import Path

import pytest

from scenar.cli import main
from scenar.io import canonical
from scenar.replay import verify_bundle


def run_aws(out: Path, port: int = 4566, seed: int = 17) -> int:
    return main(
        ["cloud", "aws-sts", "--floci-port", str(port), "--seed", str(seed), "-o", str(out)]
    )


def test_refuse_invalid_inputs_before_contact(tmp_path, capsys):
    out = tmp_path / "run"
    assert run_aws(out, port=65536) == 2
    assert "port" in capsys.readouterr().err
    assert run_aws(out, seed=-1) == 2
    assert "seed" in capsys.readouterr().err
    assert not out.exists()
    assert run_aws(tmp_path) == 2
    assert "exist" in capsys.readouterr().err


@pytest.mark.skipif("SCENAR_TEST_FLOCI_PORT" not in os.environ, reason="isolated Floci required")
def test_real_floci(tmp_path, monkeypatch):
    port = int(os.environ["SCENAR_TEST_FLOCI_PORT"])
    monkeypatch.setenv("AWS_PROFILE", "nonexistent-scenar-profile")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-canary")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-canary")
    # Reusing the same names checks teardown on the first run.
    for name in ("first", "repeat"):
        out = tmp_path / name
        assert run_aws(out, port) == 0
        assert not verify_bundle(out).qualified
        private = json.loads((out / "private/cloud.json").read_bytes())
        assert private["floci_sha256"] == os.environ["SCENAR_FLOCI_SHA256"]
        assert private["floci_version"] == "2.7.0"
        assert private["seed"] == 17
        export = tmp_path / (name + "-export")
        assert main(["export-public", str(out), "--output", str(export)]) == 0
        assert {p.name for p in export.iterdir()} == {"cloudtrail.jsonl", "withdrawal.json"}
        events = [
            json.loads(line) for line in (export / "cloudtrail.jsonl").read_bytes().splitlines()
        ]
        assert [e["eventName"] for e in events] == [
            "CreateRole",
            "PutRolePolicy",
            "AssumeRole",
            "PutObject",
            "PutObject",
            "PutRolePolicy",
            "PutObject",
        ]
        writes = [e for e in events if e["eventSource"] == "s3.amazonaws.com"]
        assert [e.get("errorCode") for e in writes] == [None, None, "AccessDenied"]
        assert len({e["eventID"] for e in events}) == 7
        assert len({e["requestParameters"]["key"] for e in writes}) == 3
        assert all(e["requestParameters"]["key"].startswith("selected/") for e in writes)
        withdrawal = json.loads((export / "withdrawal.json").read_bytes())
        assert withdrawal["source"] == "simulated"
        assert withdrawal["after_event_id"] == writes[0]["eventID"]
        assert {e["userIdentity"]["arn"] for e in writes} == {withdrawal["session_arn"]}
        for file in out.rglob("*"):
            if file.is_file():
                for word in (
                    b"ambient-canary",
                    b"accesskeyid",
                    b"secret",
                    b"sessiontoken",
                    b"asia",
                ):
                    assert word not in file.read_bytes().lower()
        for file in export.iterdir():
            for word in (b"expected", b"seed", b"floci_sha256"):
                assert word not in file.read_bytes()

    path = out / "public/cloudtrail.jsonl"
    events[-1]["userIdentity"]["accessKeyId"] = "leak"
    path.write_bytes(b"".join(canonical(event) + b"\n" for event in events))
    manifest = json.loads((out / "manifest.json").read_text())
    artifact = next(f for f in manifest["files"] if f["path"] == "public/cloudtrail.jsonl")
    artifact.update(sha256=hashlib.sha256(path.read_bytes()).hexdigest(), size=path.stat().st_size)
    manifest["bundle_id"] = "cloud-" + hashlib.sha256(canonical(manifest["files"])).hexdigest()
    (out / "manifest.json").write_text(json.dumps(manifest))
    assert main(["export-public", str(out), "--output", str(tmp_path / "leak")]) == 2
    assert not (tmp_path / "leak").exists()


def test_unexpected_loopback_service_fails_without_capture(tmp_path, capsys):
    import http.server
    import threading

    class OtherService(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"UP","cloud":"aws","version":"wrong","secret":"canary"}')

    with http.server.HTTPServer(("127.0.0.1", 0), OtherService) as server:
        worker = threading.Thread(target=server.handle_request, daemon=True)
        worker.start()
        out = tmp_path / "run"
        assert run_aws(out, port=server.server_port) == 2
        worker.join(timeout=2)
    assert not out.exists()
    error = capsys.readouterr().err
    assert "Floci" in error and "canary" not in error


def test_reject_broken_or_oversized_trail():
    import gzip

    from scenar.cloud.floci import decode_log

    for raw in [
        b"invalid",
        gzip.compress(b"{}"),
        gzip.compress(b" " * 1_100_000 + b'{"Records":[]}'),
    ]:
        with pytest.raises(ValueError, match="CloudTrail"):
            decode_log(raw)


def test_missing_trail_fails_probe():
    from scenar.cloud.floci import read_trail

    class NoDelivery:
        def list_objects_v2(self, **kwargs):
            return {"KeyCount": 0, "IsTruncated": False}

    with pytest.raises(RuntimeError, match="CloudTrail"):
        read_trail(NoDelivery(), "empty-bucket", timeout=0)


def test_offline_trail_reconciliation():
    from scenar.cloud.aws import Event, Protocol, ordered_events

    # Sanitized output of the real-server test. Files may arrive out of order.
    snapshot = json.loads((Path(__file__).parent / "fixtures/floci-2.7.0.json").read_bytes())
    protocol = Protocol.model_validate(snapshot["protocol"])
    events = [Event.model_validate(e) for e in snapshot["events"]]
    assert ordered_events(protocol, list(reversed(events))) == events
    bad_denial = events[-1].model_copy(update={"errorCode": None})
    duplicate = events[-1].model_copy(update={"requestID": events[3].requestID})
    bad_actor = events[-1].model_copy(update={"userIdentity": events[0].userIdentity})
    control = events[-1].requestParameters.model_copy(update={"key": protocol.control})
    outside = events[-1].model_copy(update={"requestParameters": control})
    for replacement in [bad_denial, bad_actor, outside, events[3], duplicate]:
        with pytest.raises(ValueError, match="CloudTrail"):
            ordered_events(protocol, [*events[:-1], replacement])
    with pytest.raises(ValueError, match="CloudTrail"):
        ordered_events(protocol, events[:-1])
    with pytest.raises(ValueError, match="inventory"):
        ordered_events(protocol.model_copy(update={"stored_keys": []}), events)


def test_invalid_event_timestamp_is_rejected():
    from scenar.cloud.aws import Event

    snapshot = json.loads((Path(__file__).parent / "fixtures/floci-2.7.0.json").read_bytes())
    with pytest.raises(ValueError, match="eventTime"):
        Event.model_validate(dict(snapshot["events"][0], eventTime="2026-99-99T25:00:00Z"))


def test_empty_sts_credentials_never_become_admin():
    from botocore.session import Session

    from scenar.cloud.floci import _client

    for bad in [{}, {"AccessKeyId": "", "SecretAccessKey": "", "SessionToken": ""}]:
        with pytest.raises(ValueError):
            _client(Session(), "s3", 4566, bad)


@pytest.mark.skipif("SCENAR_TEST_FLOCI_PORT" not in os.environ, reason="isolated Floci required")
def test_delivery_failure_cleans_up_without_export(tmp_path, monkeypatch):
    from scenar.cloud import floci

    def missing(*args, **kwargs):
        raise RuntimeError("Missing test log")

    port = int(os.environ["SCENAR_TEST_FLOCI_PORT"])
    out = tmp_path / "run"
    with monkeypatch.context() as patch:
        patch.setattr(floci, "read_trail", missing)
        assert run_aws(out, port, seed=3) == 2
        assert not out.exists()
    assert run_aws(out, port, seed=3) == 0
    assert verify_bundle(out).maturity == "experimental"


@pytest.mark.skipif("SCENAR_TEST_FLOCI_PORT" not in os.environ, reason="isolated Floci required")
def test_existing_bucket_survives_preflight(tmp_path, capsys):
    import boto3
    from botocore.config import Config

    port = int(os.environ["SCENAR_TEST_FLOCI_PORT"])
    client = boto3.client(
        "s3",
        endpoint_url=f"http://127.0.0.1:{port}",
        region_name="us-east-1",
        aws_access_key_id="test",
        aws_secret_access_key="test",
        config=Config(proxies={}, s3={"addressing_style": "path"}),
    )
    bucket = "existing-scenar-control"
    client.create_bucket(Bucket=bucket)
    try:
        client.put_object(Bucket=bucket, Key="canary", Body=b"preserve")
        out = tmp_path / "run"
        assert run_aws(out, port) == 2
        assert "fresh Floci" in capsys.readouterr().err
        assert not out.exists()
        assert client.get_object(Bucket=bucket, Key="canary")["Body"].read() == b"preserve"
    finally:
        client.delete_object(Bucket=bucket, Key="canary")
        client.delete_bucket(Bucket=bucket)
        client.close()


@pytest.mark.skipif("SCENAR_TEST_FLOCI_PORT" not in os.environ, reason="isolated Floci required")
def test_host_dispatch_is_single_use_and_fail_closed(tmp_path):
    from scenar.cloud.aws import generate

    port = int(os.environ["SCENAR_TEST_FLOCI_PORT"])

    def decline(_write):
        return "invented"

    def once(write):
        request = write()
        with pytest.raises(RuntimeError, match="already dispatched"):
            write()
        return request

    with pytest.raises(RuntimeError, match="missing or mismatched"):
        generate(port, 17, tmp_path / "declined", dispatch=decline)
    assert not (tmp_path / "declined").exists()
    generate(port, 17, tmp_path / "allowed", dispatch=once)
    assert not verify_bundle(tmp_path / "allowed").qualified
