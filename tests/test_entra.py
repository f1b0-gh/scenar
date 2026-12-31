import hashlib
import json

import pytest
from scenar_cloud.entra import generate

from scenar.replay import verify_bundle
from scenar.storage import export_public


def test_inventory(tmp_path):
    root = tmp_path / "traces"
    generate(17, root)
    assert verify_bundle(root).maturity == "experimental"
    index = json.loads((root / "private/cloud.json").read_bytes())["cases"]
    families = {name.split("/")[0] for name in index}
    assert len(families) == 15
    for family in families:
        for case in ("positive", "benign", "insufficient", "duplicate", "delayed", "reordered"):
            assert f"{family}/{case}" in index
    export_public(root, tmp_path / "export")
    outputs = list((tmp_path / "export").iterdir())
    assert {file.name for file in outputs} == {entry["file"] for entry in index.values()}
    for path in outputs:
        assert path.name == hashlib.sha256(path.read_bytes()).hexdigest() + ".jsonl"
        assert not any(
            key in path.read_text()
            for key in (
                "expected",
                "verdict",
                "Bearer ",
                "https://",
                "RequestUri",
                "secret",
                "approved",
                "forbidden",
                "may_delegate",
                "mandate_target",
                "allowed",
            )
        )
    a = index["undelegated-identity-creation/positive"]
    b = index["undelegated-identity-creation/benign"]
    assert a["file"] == b["file"]
    assert a["context"] != b["context"]


def test_unknown_principal_stays_unknown(tmp_path):
    root = tmp_path / "cases"
    generate(17, root)
    index = json.loads((root / "private/cloud.json").read_bytes())["cases"]
    rows = (
        (root / "public" / index["self-role-assignment/insufficient"]["file"])
        .read_text()
        .splitlines()
    )
    assert "ServicePrincipalId" not in json.loads(rows[-1])


def test_resealed_entra_answer_is_rejected(tmp_path):
    from scenar_cloud.bundle import cloud_manifest

    from scenar.io import write_json

    root = tmp_path / "cases"
    generate(17, root)
    path = next((root / "public").iterdir())
    path.write_text(path.read_text() + '{"approved":"no"}\n')
    write_json(root / "manifest.json", cloud_manifest(root).model_dump(mode="json", by_alias=True))
    with pytest.raises(ValueError):
        export_public(root, tmp_path / "leaked")
    assert not (tmp_path / "leaked").exists()
