"""Exercise the tagged Studio importer and visualizer with Scenar's branch-office example."""

import os
from pathlib import Path
from shutil import copyfile

import pytest
from evidenceforge.studio.service import create_app
from fastapi.testclient import TestClient


def test_branch_office_visualizer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "branch-office.yaml"
    copyfile(os.environ["SCENAR_BRANCH_SCENARIO"], source)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    monkeypatch.setenv("EFORGE_STUDIO_HOME", str(tmp_path / "studio"))
    examples = tmp_path / "empty-examples"
    examples.mkdir()
    monkeypatch.setenv("EFORGE_STUDIO_EXAMPLES_DIR", str(examples))

    with TestClient(create_app(token="test"), headers={"X-EForge-Token": "test"}) as client:
        preview = client.post(
            "/v1/imports/scenario/preview", json={"path": str(source), "name": "branch-office"}
        )
        preview.raise_for_status()
        review = preview.json()
        assert review["can_import"], review
        imported = client.post(f"/v1/imports/{review['id']}/commit", json={})
        imported.raise_for_status()
        item = imported.json()["item"]
        response = client.get(f"/v1/scenarios/{item['id']}/environment")
        response.raise_for_status()

    report = response.json()
    assert report["valid"], report["error"]
    topology = report["topology"]
    assert {segment["name"] for segment in topology["segments"]} == {
        "workstations",
        "servers",
        "dmz",
    }
    portal = next(host for host in topology["hosts"] if host["hostname"] == "WEB-BO-01")
    assert (portal["primary_segment_id"], portal["ip"], portal["public_address"]) == (
        "segment:dmz",
        "10.44.30.10",
        "45.83.220.5",
    )
    firewall = next(device for device in topology["devices"] if device["hostname"] == "FW-BO-EDGE")
    assert firewall["kind"] == "firewall" and firewall["default_action"] == "deny"
    assert (portal["ip"], portal["public_address"]) in {
        (rule["real_ip"], rule["mapped_ip"])
        for rule in firewall["nat_rules"]
        if rule["type"] == "static"
    }
