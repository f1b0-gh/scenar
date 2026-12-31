import json

import pytest
from pydantic import ValidationError
from scenar_cloud.agent_itdr import Observation, generate


def cases(root):
    index = json.loads((root / "private/cloud.json").read_bytes())["cases"]
    return {name: root / "public" / entry["file"] for name, entry in index.items()}


def test_replayable_two_instance_case(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    generate(17, a)
    generate(17, b)
    assert {key: path.read_bytes() for key, path in cases(a).items()} == {
        key: path.read_bytes() for key, path in cases(b).items()
    }
    rows = cases(a)["positive"].read_text().splitlines()
    parsed = [Observation.model_validate_json(line, strict=True) for line in rows]
    inventory = [r.data for r in parsed if r.data.table == "Inventory"]
    assert {entry.AgentId for entry in inventory} == {"instance-a", "instance-b"}
    assert {entry.BlueprintId for entry in inventory} == {"blue-p"}
    for path in (a / "public").iterdir():
        for line in path.read_text().splitlines():
            Observation.model_validate_json(line, strict=True)
            assert not any(
                term in line
                for term in ("expected", "verdict", "RiskEvidence", "Bearer ", "https://")
            )
    row = json.loads(rows[0])
    for change in (
        {"source": "azure.live"},
        {"format": "wrong"},
        {"arrived": True},
        {"extra": "token"},
    ):
        with pytest.raises(ValidationError):
            Observation.model_validate_json(json.dumps({**row, **change}))
    with pytest.raises(FileExistsError):
        generate(17, a)


@pytest.mark.parametrize(
    ("key", "changes"),
    [
        ("grant-a", {"Expires": 1}),
        ("inventory-a", {"Until": 1}),
        ("retry", {"RequestId": "overwrite"}),
        ("receipt-overwrite", {"Session": "session-a"}),
        ("receipt-publish", {"Call": None}),
        ("risk-1", {"DetectedDateTime": 1}),
        ("instance-a", {"RiskLastModifiedDateTime": 1800004900}),
        ("request", {"Route": "directory/raw"}),
    ],
)
def test_inconsistent_observations_are_rejected(key, changes):
    from scenar_cloud.agent_itdr import baseline

    row = baseline()[key]
    row["data"].update(changes)
    with pytest.raises(ValidationError):
        Observation.model_validate(row)


def test_cli_seed_only_changes_delivery_order(tmp_path):
    from scenar.cli import main

    a, b = tmp_path / "cli", tmp_path / "second"
    assert main(["cloud", "agent-itdr", "--output", str(a)]) == 0
    generate(18, b)
    assert len(cases(a)) == 41
    assert cases(a)["positive"].read_bytes() == cases(b)["positive"].read_bytes()
    first = cases(a)["reordered"].read_bytes().splitlines()
    second = cases(b)["reordered"].read_bytes().splitlines()
    assert first != second
    assert sorted(first) == sorted(second)
