from scenar.cloud.entra import generate


def test_inventory(tmp_path):
    root = tmp_path / "traces"
    generate(17, root)
    assert len(list(root.iterdir())) == 15
    for folder in root.iterdir():
        assert {p.stem for p in folder.iterdir()} >= {
            "positive",
            "benign",
            "insufficient",
            "duplicate",
            "delayed",
            "reordered",
        }
        for path in folder.iterdir():
            assert not any(
                key in path.read_text()
                for key in ("expected", "verdict", "Bearer ", "https://", "RequestUri", "secret")
            )


def test_unknown_principal_stays_unknown(tmp_path):
    import json

    root = tmp_path / "cases"
    generate(17, root)
    rows = (root / "self-role-assignment/insufficient.jsonl").read_text().splitlines()
    assert "ServicePrincipalId" not in json.loads(rows[-1])
