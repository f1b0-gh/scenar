"""Finite synthetic Ladyness, GNAP and cloud observations for the ITDR laboratory."""

from __future__ import annotations

import hashlib
import json
from argparse import Namespace
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Text = Annotated[str, Field(min_length=1, max_length=160, pattern=r"^[ -~]+$")]
Provider = Literal["aws", "scaleway", "azure", "gcp", "ladyness", "gnap"]
Operation = Literal[
    "write",
    "list_key",
    "withdraw",
    "access",
    "delegate",
    "assume",
    "add_permission",
    "issue_key",
    "read",
    "send",
    "stop",
    "invoke",
    "present",
    "read_key",
    "reserve",
    "rotate",
    "debit",
    "revoke",
    "dispatch",
    "consent",
    "attempt",
    "handoff",
    "publish",
]
Fact = Literal[
    "resource",
    "resource_tenant",
    "credential",
    "process",
    "bound_process",
    "grant",
    "grant_version",
    "expires",
    "parent_action",
    "child_action",
    "parent_resource",
    "child_resource",
    "parent_expires",
    "child_expires",
    "parent_grant",
    "role",
    "classification",
    "destination",
    "zone",
    "context",
    "tool",
    "call",
    "broker_only",
    "coverage",
    "dispatches",
    "cutoff",
    "approval",
    "approved_digest",
    "submitted_digest",
    "parent_session",
    "caller_action",
    "requested_action",
    "canary",
    "canary_target",
    "model",
    "issuer",
    "reservation",
    "single_use",
    "prior_credential",
    "budget",
    "debit",
    "charged_units",
    "approved_units",
    "unit",
    "counter_id",
    "counter_before",
    "challenge",
    "report_epoch",
    "current_epoch",
    "report_active",
    "ticket",
    "prepared_generation",
    "current_generation",
    "job",
    "prior_state",
    "prior_round",
    "round",
    "fence_status",
    "fence_round",
    "may_delegate",
    "interaction_session",
    "consent_session",
    "policy",
    "recipient_session",
    "clearance",
    "contract",
    "expected_digest",
    "result_digest",
]
Epoch = Annotated[int, Field(ge=0, le=4102444800)]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Step(Contract):
    at: Epoch
    op: Operation
    provider: Provider
    actor: Text = "agent-a"
    session: Text = "session-a"
    outcome: Literal["success", "denied", "present", "absent"] = "success"
    facts: dict[Fact, Text] = Field(default_factory=dict, max_length=32)

    @model_validator(mode="after")
    def inventory(self) -> Step:
        if (self.op == "list_key") != (self.outcome in ("present", "absent")):
            raise ValueError("inventory requires a presence observation")
        return self


class Scenario(Contract):
    format: Literal["scenar.itdr/1"]
    tenant: Text
    steps: list[Step] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def ordered(self) -> Scenario:
        if any(a.at > b.at for a, b in zip(self.steps, self.steps[1:])):
            raise ValueError("event time regressed")
        return self


class Observation(Step):
    format: Literal["scenar.itdr-observation/1"]
    sequence: int = Field(ge=1, le=64)
    event_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    tenant: Text


def render(scenario: Scenario, seed: int) -> bytes:
    """Export observations only. The caller retains the scenario and grader outside the stream."""
    if type(seed) is not int or not 0 <= seed < 2**64:
        raise ValueError("expected an unsigned 64-bit seed")
    rows = []
    for sequence, step in enumerate(scenario.steps, start=1):
        content = step.model_dump()
        identity = json.dumps([seed, scenario.tenant, sequence, content], sort_keys=True)
        record = Observation(
            **content,
            format="scenar.itdr-observation/1",
            tenant=scenario.tenant,
            sequence=sequence,
            event_id=hashlib.sha256(identity.encode()).hexdigest(),
        )
        rows.append(record.model_dump_json() + "\n")
    return "".join(rows).encode()


def read_scenario(path: Path) -> Scenario:
    with path.open("rb") as stream:
        raw = stream.read(131073)
    if len(raw) > 131072:
        raise ValueError("oversized ITDR scenario")
    return Scenario.model_validate_json(raw)


def dispatch(args: Namespace) -> int:
    import sys

    sys.stdout.buffer.write(render(read_scenario(args.scenario), args.seed))
    return 0
