"""Cloud experiments exercise the CLI, including the restricted bundle boundary."""

import hashlib
import json
import os
from pathlib import Path

import pytest

from scenar.cli import main
from scenar.io import canonical
from scenar.replay import verify_bundle


def run_cloud(out: Path, port: int = 8080, seed: int = 17) -> int:
    return main(
        [
            "cloud",
            "scaleway-iam",
            "--mockway-port",
            str(port),
            "--seed",
            str(seed),
            "--output",
            str(out),
        ]
    )


def check_pair(out: Path) -> None:
    manifest = verify_bundle(out)
    assert not manifest.qualified
    assert manifest.maturity == "experimental"
    private = json.loads((out / "private/cloud.json").read_bytes())
    rows = [json.loads(line) for line in (out / "public/iam.jsonl").read_bytes().splitlines()]
    assert len(rows) == len(private["expected"]) == 2
    assert set(private["expected"].values()) == {"credential_persisted", "credential_removed"}
    assert {row["application_ref"] for row in rows} == set(private["expected"])
    for row in rows:
        key = row["withdrawal"]["key_ref"]
        assert row["withdrawal"]["source"] == "simulated"
        assert row["source"] == "mockway"
        assert len(row["before"]) == 2 and key in row["before"]
        control = set(row["before"]) - {key}
        assert len(control) == 1
        assert set(row["after_remediation"]) == control
        expected = private["expected"][row["application_ref"]]
        after = set(row["after_withdrawal"])
        assert after == (set(row["before"]) if expected == "credential_persisted" else control)
    export = out.parent / (out.name + "-export")
    assert main(["export-public", str(out), "--output", str(export)]) == 0
    assert list(export.iterdir()) == [export / "iam.jsonl"]
    exported = (export / "iam.jsonl").read_bytes()
    for word in (b"secret", b"access_key", b"credential_persisted", b"credential_removed", b"seed"):
        assert word not in exported


def test_reject_invalid_port_without_creating_output(tmp_path):
    out = tmp_path / "bad"
    assert run_cloud(out, 65536) == 2
    assert not out.exists()


def test_refuse_overwrite_before_contact(tmp_path, capsys):
    assert run_cloud(tmp_path) == 2
    assert "exist" in capsys.readouterr().err.lower()


@pytest.mark.skipif(
    "SCENAR_TEST_MOCKWAY_PORT" not in os.environ, reason="isolated Mockway required"
)
def test_real_mockway(tmp_path):
    port = int(os.environ["SCENAR_TEST_MOCKWAY_PORT"])
    for name in ("first", "repeat"):
        out = tmp_path / name
        assert run_cloud(out, port) == 0
        check_pair(out)
    assert (tmp_path / "first/public/iam.jsonl").read_bytes() == (
        tmp_path / "repeat/public/iam.jsonl"
    ).read_bytes()


def test_verified_export_rejects_resealed_leak(tmp_path, monkeypatch):
    from scenar.cloud import mockway

    monkeypatch.setattr(mockway, "request", IAMServer())
    out = tmp_path / "run"
    assert run_cloud(out) == 0
    check_pair(out)
    path = out / "public/iam.jsonl"
    row, second = path.read_text().splitlines()
    path.write_text(json.dumps({**json.loads(row), "truth": "private"}) + "\n" + second + "\n")
    manifest = json.loads((out / "manifest.json").read_text())
    artifact = next(f for f in manifest["files"] if f["path"] == "public/iam.jsonl")
    artifact.update(sha256=hashlib.sha256(path.read_bytes()).hexdigest(), size=path.stat().st_size)
    manifest["bundle_id"] = "cloud-" + hashlib.sha256(canonical(manifest["files"])).hexdigest()
    (out / "manifest.json").write_text(json.dumps(manifest))
    assert main(["export-public", str(out), "--output", str(tmp_path / "leak")]) == 2
    assert not (tmp_path / "leak").exists()


class IAMServer:
    """Small HTTP-boundary fixture for offline tests and injected bad replies."""

    def __init__(self):
        self.apps = {}
        self.keys = {}
        self.policies = {}
        self.count = 0

    def __call__(self, port, method, path, body=None):
        if path == "/mock/state/iam":
            return {
                "applications": list(self.apps.values()),
                "api_keys": list(self.keys.values()),
                "policies": list(self.policies.values()),
            }
        route = path.removeprefix("/iam/v1alpha1/")
        if route.startswith("rules?policy_id="):
            policy = route.split("=")[1]
            return {
                "rules": [dict(rule, policy_id=policy) for rule in self.policies[policy]["rules"]],
                "total_count": 1,
            }
        collection, _, identifier = route.partition("/")
        store = {"applications": self.apps, "api-keys": self.keys, "policies": self.policies}[
            collection
        ]
        if method == "POST":
            self.count += 1
            if collection == "api-keys":
                uid = f"SCW{self.count:017}"
                store[uid] = dict(body, access_key=uid, secret_key="sensitive-canary")
            else:
                uid = f"00000000-0000-4000-8000-{self.count:012}"
                store[uid] = dict(body, id=uid)
            return store[uid]
        if method == "GET" and not identifier:
            return {"api_keys": list(self.keys.values()), "total_count": len(self.keys)}
        if method == "GET":
            return store[identifier]
        if method == "DELETE":
            del store[identifier]
            return {}
        raise AssertionError(method)


def test_partial_inventory_is_not_proof_of_removal(tmp_path, monkeypatch, capsys):
    from scenar.cloud import mockway

    backend = IAMServer()

    def incomplete(*args, **kwargs):
        result = backend(*args, **kwargs)
        if "total_count" in result and "api_keys" in result:
            result["api_keys"] = []
        return result

    monkeypatch.setattr(mockway, "request", incomplete)
    out = tmp_path / "out"
    assert run_cloud(out) == 2
    assert not (out / "manifest.json").exists()
    assert not backend.keys and not backend.apps and not backend.policies
    assert "sensitive-canary" not in capsys.readouterr().err


def test_never_reset_an_existing_iam_environment(tmp_path, monkeypatch):
    from scenar.cloud import mockway

    backend = IAMServer()
    backend.apps["existing"] = {"name": "do not touch"}
    monkeypatch.setattr(mockway, "request", backend)
    assert run_cloud(tmp_path / "out") == 2
    assert backend.apps == {"existing": {"name": "do not touch"}}
    assert backend.count == 0


def test_missing_policy_readback_prevents_capture(tmp_path, monkeypatch):
    from scenar.cloud import mockway

    backend = IAMServer()

    def missing(port, method, path, body=None):
        if "/rules?" in path:
            return {"rules": [], "total_count": 0}
        return backend(port, method, path, body)

    monkeypatch.setattr(mockway, "request", missing)
    out = tmp_path / "run"
    assert run_cloud(out) == 2
    assert not backend.apps and not backend.policies
    assert not (out / "public").exists()


def test_capture_records_private_backend_identity_only(tmp_path, monkeypatch):
    from scenar.cloud import mockway

    monkeypatch.setattr(mockway, "request", IAMServer())
    monkeypatch.setenv("SCENAR_MOCKWAY_SHA256", "a" * 64)
    out = tmp_path / "run"
    assert run_cloud(out, seed=5) == 0
    private = json.loads((out / "private/cloud.json").read_bytes())
    assert private["mockway_sha256"] == "a" * 64
    assert private["enforcement"] == "unverified"
    assert b"a" * 64 not in (out / "public/iam.jsonl").read_bytes()
    for path in out.rglob("*"):
        if path.is_file():
            assert b"sensitive-canary" not in path.read_bytes()
            assert b"SCW000" not in path.read_bytes()
    check_pair(out)
