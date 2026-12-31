import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from scenar_cloud.itdr import Observation, Scenario, render

from scenar.cli import main


def sample() -> dict:
    return {
        "format": "scenar.itdr/1",
        "tenant": "lab",
        "steps": [{"at": 1, "op": "write", "provider": "aws"}] * 2,
    }


def test_stream(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    source = tmp_path / "example.json"
    source.write_text(json.dumps(sample()))
    assert main(["itdr", str(source)]) == 0
    data = capsys.readouterr().out.encode()
    scenario = Scenario.model_validate(sample())
    assert data == render(scenario, 17) != render(scenario, 18)
    rows = [Observation.model_validate_json(line) for line in data.splitlines()]
    assert [row.sequence for row in rows] == [1, 2]
    assert rows[0].event_id != rows[1].event_id


@pytest.mark.parametrize(
    "changes",
    [
        {"at": False},
        {"at": 0},
        {"expected": "positive"},
        {"provider": "unknown"},
        {"op": "list_key"},
        {"facts": {"itdr.withdrawn": "yes"}},
        {"facts": {"token": "secret"}},
    ],
)
def test_bad_row(changes: dict) -> None:
    doc = sample()
    doc["steps"][1] = {**doc["steps"][1], **changes}
    with pytest.raises(ValidationError):
        Scenario.model_validate_json(json.dumps(doc))


def test_reservations_carry_raw_identifiers_only() -> None:
    raw = sample()
    raw["steps"] = [
        {
            "at": 1,
            "op": "reserve",
            "provider": "gnap",
            "facts": {"issuer": "i", "single_use": "yes", "reservation": "r", "approval": "a"},
        }
    ]
    doc = Scenario.model_validate(raw)
    assert json.loads(render(doc, 17))["facts"] == raw["steps"][0]["facts"]
    for field in ("approval.double_spend", "rotation.prior_reservation", "policy.read_recent"):
        raw["steps"][0]["facts"] = {field: "yes"}
        with pytest.raises(ValidationError):
            Scenario.model_validate(raw)
