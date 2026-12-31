"""Public decisions must be fixed before they meet private episode labels."""

import json
import xml.etree.ElementTree as ET
from itertools import product

import pytest

from scenar.cli import main
from scenar.evaluation import bench, models, native
from scenar.evaluation.audit import read_records
from scenar.io import digest, write_json
from scenar.replay import verify_bundle
from scenar.runner import load_protocol, save_protocol, seal_bundle
from tests.test_investigation_episodes import fixture
from tests.test_storage import bundle

SOURCE = "data/windows_event_sysmon.xml"
ARCHIVE = f"{SOURCE}#a"
DISCOVER = f"{SOURCE}#d"


def native_fixture(folder, case, snapshot):
    xml = ET.Element("Events")
    births = []
    steps = {"p": "shell-0#0", "d": "discover-0#0", "a": "archive-0#0"}
    for record in snapshot.records:
        event = ET.SubElement(xml, "Event")
        system = ET.SubElement(event, "System")
        key = record.id.split("#")[1]
        ET.SubElement(system, "EventRecordID").text = key
        ET.SubElement(system, "EventID").text = str(record.event_id)
        ET.SubElement(system, "Computer").text = record.host
        ET.SubElement(system, "TimeCreated", SystemTime=record.time.isoformat())
        fields = ET.SubElement(event, "EventData")
        for name, value in record.data.items():
            ET.SubElement(fields, "Data", Name=name).text = value
        if key in steps:
            births.append(
                {
                    "record_id": steps[key],
                    "intent_id": key,
                    "emitted": True,
                    "kind": "process",
                    "system": "fs",
                    "actor": "admin",
                    "time": record.time.isoformat(),
                    "attributes": {
                        "pid": int(record.data["ProcessId"]),
                        "command_line": record.data["CommandLine"],
                        "process_name": record.data["Image"],
                    },
                }
            )
    path = folder / "bundle" / SOURCE
    path.parent.mkdir()
    ET.ElementTree(xml).write(path)
    truth = {"events": births}
    write_json(folder / "bundle/GROUND_TRUTH.json", truth)
    _, hashes = read_records(folder / "bundle")
    oracle, index = native.reconcile_case(
        truth, snapshot.records, case.model_dump(mode="json"), hashes
    )
    write_json(folder / "private-observation-index.json", {"observations": index})
    write_json(folder / "private-oracle.json", oracle.model_dump())
    return oracle


def scored_run(tmp_path, *, divergent=False):
    root = bundle(tmp_path)
    protocol = load_protocol(root)
    protocol.policies = ["context"]
    protocol.contexts = ["available", "withheld"]
    protocol.budgets = [0, 64]
    (root / "public/feed.json").unlink()
    snapshot = models.Snapshot.model_validate(fixture())
    for record in snapshot.records:
        record.id = f"{SOURCE}#{record.id}"
    for case in protocol.cases:
        folder = root / "private/attempts" / case.id
        # Identical observations and two different private adjudications.
        case.private.episodes["e0"] = "benign" if case.seed == 9501 else "actionable"
        if divergent and case.seed == 9502:
            case.seed = 9501
            snapshot.records[1].data["CurrentDirectory"] = "different"
        oracle = native_fixture(folder, case, snapshot)
        feed = bench.candidate_feed(snapshot)
        write_json(folder / "candidate-feed.json", feed)
        rows = []
        for context, budget in product(protocol.contexts, protocol.budgets):
            view = (
                snapshot
                if context == "available"
                else snapshot.model_copy(update={"approvals": []})
            )
            result = bench.investigate(view, "context", budget)
            path = folder / f"{context}-context-{budget}.json"
            write_json(path, result.model_dump(mode="json"))
            rows.append(
                dict(
                    case=case.id,
                    family=case.family,
                    seed=case.seed,
                    context=context,
                    policy="context",
                    budget=budget,
                    diagnostic_only=False,
                    result=path.name,
                    result_sha256=digest(path),
                    metrics=bench.grade(result, oracle),
                    elapsed_seconds=0,
                )
            )
        write_json(folder / "comparisons.json", rows)
    save_protocol(root, protocol)
    for capture in seal_bundle(root).captures:
        public = root / "public" / f"{capture.source_sha256}.json"
        public.write_bytes(
            (root / "private/attempts" / capture.id / "candidate-feed.json").read_bytes()
        )
    seal_bundle(root)
    return root, digest(public)


def test_reference_decisions_are_scored_per_setting(tmp_path, capsys):
    root, _ = scored_run(tmp_path)
    assert main(["grade-investigation", str(root)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["captures"] == 2 and report["distinct_feeds"] == 1
    assert report["comparisons"] == 8
    scores = {(s["context"], s["budget"]): s for s in report["scores"]}
    assert len(scores) == 4
    for status in ("actionable", "benign"):
        assert scores["available", 64][status]["clear"] == 2
        assert scores["withheld", 64][status]["escalate"] == 2
        assert scores["available", 0][status]["unresolved"] == 2
    assert report["manifest_sha256"] == digest(root / "manifest.json")


def test_external_decisions_apply_once_to_each_matching_capture(tmp_path, capsys):
    root, key = scored_run(tmp_path)
    predictions = tmp_path / "decisions.json"
    write_json(
        predictions,
        {
            "schema": "scenar/investigation-decisions/v1",
            "feeds": {key: {ARCHIVE: "escalate", DISCOVER: "unresolved"}},
        },
    )
    assert main(["grade-investigation", str(root), "--predictions", str(predictions)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["predictions_sha256"] == digest(predictions)
    assert report["comparisons"] == 2
    [score] = report["scores"]
    assert score["policy"] == "external" and score["context"] == "public"
    assert (
        score["actionable"]
        == score["benign"]
        == {"clear": 0, "escalate": 1, "unresolved": 1, "missing": 0}
    )


def test_unknown_or_missing_actions_are_never_silent_negatives():
    from scenar.evaluation.grading import Score

    oracle = models.Oracle(
        episodes={"a": "actionable", "b": "benign", "u": "unknown"},
        actions={"miss": ["a"], "partial": ["a", "u"], "uncertain": ["b", "u"], "ok": ["b"]},
    )
    score = Score(policy="context", context="available", budget=4)
    score.add(
        {"ok": "clear", "partial": "clear", "uncertain": "escalate", "noise": "unresolved"}, oracle
    )
    assert score.actionable.missing == score.actionable.clear == 1
    assert score.unknown.escalate == score.unknown.unresolved == 1
    assert score.benign.clear == 1 and score.benign.escalate == 0


@pytest.mark.parametrize("error", ["foreign", "missing", "extra", "verdict", "schema"])
def test_predictions_require_exact_public_population(tmp_path, capsys, error):
    root, key = scored_run(tmp_path)
    predictions = tmp_path / "decisions.json"
    decisions = {DISCOVER: "clear", ARCHIVE: "escalate"}
    payload = {"schema": "scenar/investigation-decisions/v1", "feeds": {key: decisions}}
    if error == "foreign":
        payload["feeds"] = {"benign_only-9501": decisions}
    if error == "missing":
        del decisions[ARCHIVE]
    if error == "extra":
        decisions["foreign"] = "clear"
    if error == "verdict":
        decisions[DISCOVER] = True
    if error == "schema":
        payload["schema"] = "future"
    write_json(predictions, payload)
    assert main(["grade-investigation", str(root), "--predictions", str(predictions)]) == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "error",
    [
        "checksum",
        "failed",
        "incomplete",
        "diagnostic",
        "wrong_hash",
        "wrong_feed",
        "wrong_observation",
        "forged_candidate",
        "wrong_window",
    ],
)
def test_incomplete_or_inconsistent_results_cannot_score(tmp_path, capsys, error):
    root, _ = scored_run(tmp_path)
    folder = root / "private/attempts/benign_only-9501"
    rows = json.loads((folder / "comparisons.json").read_bytes())
    if error == "incomplete":
        rows.pop()
    elif error == "diagnostic":
        rows[0]["diagnostic_only"] = True
    elif error == "wrong_hash":
        rows[0]["result_sha256"] = "0" * 64
    elif error == "failed":
        write_json(folder / "quality.stdout", {"acceptance_passed": False})
    elif error == "wrong_observation":
        path = folder / "private-oracle.json"
        oracle = json.loads(path.read_bytes())
        oracle["actions"]["invented"] = oracle["actions"].pop(ARCHIVE)
        write_json(path, oracle)
    elif error in {"forged_candidate", "wrong_window"}:
        path = folder / "candidate-feed.json"
        public = root / "public" / f"{verify_bundle(root).captures[0].source_sha256}.json"
        feed = json.loads(path.read_bytes())
        if error == "forged_candidate":
            feed["candidates"][0]["input_path"] = "invented"
        else:
            feed["as_of"] = "2024-05-27T12:15:01Z"
        write_json(public, feed)
        write_json(path, feed)
    elif error == "wrong_feed":
        write_json(folder / "candidate-feed.json", {})
    write_json(folder / "comparisons.json", rows)
    seal_bundle(root)
    if error == "checksum":
        (folder / "quality.stdout").write_text("{}")
    assert main(["grade-investigation", str(root)]) == 2
    assert capsys.readouterr().out == ""


def test_duplicate_decision_keys_cannot_override_a_prior_verdict(tmp_path, capsys):
    root, key = scored_run(tmp_path)
    predictions = tmp_path / "decisions.json"
    predictions.write_text(
        '{"schema":"scenar/investigation-decisions/v1","feeds":{"'
        + key
        + '":{"'
        + DISCOVER
        + '":"clear","'
        + ARCHIVE
        + '":"clear","'
        + ARCHIVE
        + '":"escalate"}}}'
    )
    assert main(["grade-investigation", str(root), "--predictions", str(predictions)]) == 2
    assert "Duplicate" in capsys.readouterr().err


def test_sealed_manifest_cannot_omit_a_frozen_evaluation(tmp_path, capsys):
    root, _ = scored_run(tmp_path)
    manifest = verify_bundle(root)
    manifest.evaluations.pop()
    write_json(root / "manifest.json", manifest.model_dump(by_alias=True))
    assert main(["grade-investigation", str(root)]) == 2
    assert "evaluation" in capsys.readouterr().err


def test_matched_generator_inputs_require_identical_public_feeds(tmp_path, capsys):
    root, _ = scored_run(tmp_path, divergent=True)
    assert main(["grade-investigation", str(root)]) == 2
    assert "matched" in capsys.readouterr().err
