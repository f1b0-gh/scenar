"""Score escalation decisions against restricted episode membership after qualification."""

import hashlib
import json
from itertools import product
from pathlib import Path
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, TypeAdapter

from ..analysis_reports import qualified_observations
from ..bundle import BundleManifest, Case, RunProtocol
from ..io import canonical, digest
from ..replay import verify_bundle
from ..runner import load_protocol
from ..storage import verify_capture_qualification
from .bench import candidate_feed
from .models import Decision, Model, Oracle, Policy, Result, Snapshot


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key in investigation decisions")
    return result


class Predictions(Model):
    schema_id: Literal["scenar/investigation-decisions/v1"] = Field(alias="schema")
    feeds: dict[str, dict[str, Decision]]


class Comparison(Model):
    case: str
    family: str
    seed: StrictInt
    context: Literal["available", "withheld", "late"]
    policy: Policy
    budget: StrictInt
    diagnostic_only: StrictBool
    elapsed_seconds: float = Field(ge=0, allow_inf_nan=False)
    result: str
    result_sha256: str
    metrics: dict[str, StrictInt]


class Counts(Model):
    escalate: int = 0
    clear: int = 0
    unresolved: int = 0
    missing: int = 0


class Score(Model):
    policy: Policy | Literal["external"]
    context: Literal["available", "withheld", "late", "public"]
    budget: int | None
    actionable: Counts = Field(default_factory=Counts)
    benign: Counts = Field(default_factory=Counts)
    unknown: Counts = Field(default_factory=Counts)

    def add(self, decisions: dict[str, Decision], oracle: Oracle) -> None:
        for record in oracle.actions.keys() | decisions.keys():
            labels = {oracle.episodes[e] for e in oracle.actions.get(record, [])}
            # Any actionable membership requires review. Benign needs unanimous support.
            if "actionable" in labels:
                counts = self.actionable
            elif labels == {"benign"}:
                counts = self.benign
            else:
                counts = self.unknown
            match decisions.get(record):
                case "escalate":
                    counts.escalate += 1
                case "clear":
                    counts.clear += 1
                case "unresolved":
                    counts.unresolved += 1
                case None:
                    counts.missing += 1


class Report(Model):
    schema_id: Literal["scenar/investigation-scores/v1"] = Field(
        default="scenar/investigation-scores/v1", alias="schema"
    )
    manifest_sha256: str
    predictions_sha256: str | None
    captures: int
    distinct_feeds: int
    comparisons: int
    scores: list[Score]


def _inputs(
    folder: Path, public: Path, case: Case, protocol: RunProtocol
) -> tuple[str, list[str], Oracle]:
    records, oracle, _ = qualified_observations(folder, case)
    stored = Oracle.model_validate_json((folder / "private-oracle.json").read_bytes())
    if (oracle.episodes, oracle.actions) != (stored.episodes, stored.actions):
        raise ValueError(f"Oracle differs from native observations for {case.id}")
    snapshot = Snapshot(start=protocol.start, as_of=protocol.as_of, records=records)
    expected = candidate_feed(snapshot)
    raw = public.read_bytes()
    if raw != (folder / "candidate-feed.json").read_bytes() or canonical(
        json.loads(raw)
    ) != canonical(expected):
        raise ValueError(f"Public feed differs from native observations for {case.id}")
    ids = [candidate["record"]["id"] for candidate in expected["candidates"]]
    return hashlib.sha256(raw).hexdigest(), ids, oracle


def _check_evaluations(manifest: BundleManifest, protocol: RunProtocol) -> None:
    views = {v.id: (v.capture_id, v.context) for v in manifest.views}
    planned = set(product((c.id for c in protocol.cases), protocol.contexts))
    if len(views) != len(planned) or set(views.values()) != planned:
        raise ValueError("Manifest views differ from the frozen protocol")
    evaluator = hashlib.sha256(canonical(protocol.sources)).hexdigest()
    expected = set(product(views, protocol.policies, protocol.budgets, [evaluator]))
    actual = {(e.view_id, e.policy, e.budget, e.evaluator_sha256) for e in manifest.evaluations}
    if actual != expected or len(manifest.evaluations) != len(expected):
        raise ValueError("Manifest evaluations differ from the frozen protocol")


def _score_reference(
    folder: Path,
    case: Case,
    candidates: list[str],
    scores: dict[tuple[str, str, int], Score],
    oracle: Oracle,
) -> None:
    remaining = set(scores)
    rows = TypeAdapter(list[Comparison]).validate_json((folder / "comparisons.json").read_bytes())
    for row in rows:
        key = row.context, row.policy, row.budget
        name = f"{row.context}-{row.policy}-{row.budget}.json"
        if (
            row.diagnostic_only
            or key not in remaining
            or (row.case, row.family, row.seed) != (case.id, case.family, case.seed)
            or row.result != name
            or row.result_sha256 != digest(folder / name)
        ):
            raise ValueError(f"Invalid or duplicate comparison for {case.id}")
        remaining.remove(key)
        result = Result.model_validate_json((folder / name).read_bytes())
        if (
            result.policy != row.policy
            or result.budget != row.budget
            or result.candidates != candidates
        ):
            raise ValueError(f"Result differs from planned policy, budget or feed for {case.id}")
        scores[key].add(result.decisions, oracle)
    if remaining:
        raise ValueError(f"Incomplete comparisons for {case.id}")


def grade_investigation(run: Path, predictions: Path | None = None) -> Report:
    """One action count per capture and setting, even when actions share an escalation."""
    manifest_sha256 = digest(run / "manifest.json")
    manifest = verify_bundle(run)
    if not manifest.qualified:
        raise ValueError("Grading requires a fully qualified investigation run")
    protocol = load_protocol(run)
    captures = {c.id: c for c in manifest.captures}
    if captures.keys() != {case.id for case in protocol.cases}:
        raise ValueError("Capture population differs from frozen protocol")
    submitted = None
    predictions_sha256 = None
    if predictions is not None:
        raw = predictions.read_bytes()
        predictions_sha256 = hashlib.sha256(raw).hexdigest()
        submitted = Predictions.model_validate(json.loads(raw, object_pairs_hook=_unique_keys))
        external = Score(policy="external", context="public", budget=None)
    else:
        _check_evaluations(manifest, protocol)
        scores = {
            (c, p, b): Score(context=c, policy=p, budget=b)
            for c, p, b in product(protocol.contexts, protocol.policies, protocol.budgets)
        }

    matched: dict[tuple[str, int], str] = {}
    for case in protocol.cases:
        folder = run / "private/attempts" / case.id
        capture = captures[case.id]
        verify_capture_qualification(run, capture)
        public = run / "public" / f"{capture.source_sha256}.json"
        key, ids, oracle = _inputs(folder, public, case, protocol)
        if matched.setdefault((case.scenario_sha256, case.seed), key) != key:
            raise ValueError("Public feeds differ for matched scenario and seed")
        if submitted is None:
            _score_reference(folder, case, ids, scores, oracle)
        else:
            decisions = submitted.feeds.get(key)
            if decisions is None or decisions.keys() != set(ids):
                raise ValueError("Supply exactly one decision for every public candidate")
            external.add(decisions, oracle)

    feeds = set(matched.values())
    if submitted is not None and submitted.feeds.keys() != feeds:
        raise ValueError("Unexpected public feed in predictions")
    if manifest_sha256 != digest(run / "manifest.json"):
        raise ValueError("Manifest changed during grading")
    rows = list(scores.values()) if submitted is None else [external]
    return Report(
        manifest_sha256=manifest_sha256,
        predictions_sha256=predictions_sha256,
        captures=len(captures),
        distinct_feeds=len(feeds),
        comparisons=len(captures) * len(rows),
        scores=rows,
    )
