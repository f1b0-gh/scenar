import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from scenar.cli import main
from scenar.itdr import Observation, Scenario, render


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
