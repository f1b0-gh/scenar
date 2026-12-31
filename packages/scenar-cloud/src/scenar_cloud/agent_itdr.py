"""Finite two-agent Entra traces. No rule IDs, labels or detection verdicts on the wire."""

import json
from copy import deepcopy
from pathlib import Path
from random import Random
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .entra import START
from .traces import Traces, write_traces

NINE = START + 3600
Text = Annotated[str, Field(pattern=r"^[a-zA-Z0-9._-]{1,96}$")]
Time = Annotated[int, Field(ge=0, le=253402300799)]
Subject = Literal["AgentIdentity", "AgentUser", "AgentIdentityBlueprintPrincipal"]
Action = Literal["PutBlob", "GetBlob"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Inventory(Model):
    table: Literal["Inventory"]
    Principal: Text
    AgentId: Text
    BlueprintId: Text
    BlueprintPrincipalId: Text | None = None
    AgentUserId: Text | None = None
    IdentityType: Subject
    Until: Time
    Revision: int = Field(gt=0)


class Grant(Model):
    table: Literal["GNAP"]
    Principal: Text
    AgentId: Text
    Action: Action
    Target: Text
    ResourceTenantId: Text
    Revision: int = Field(gt=0)
    Expires: Time
    Exclusive: bool
    Alternate: bool


class Withdrawal(Model):
    table: Literal["Withdrawal"]
    GrantId: Text
    Revision: int = Field(gt=0)


class Receipt(Model):
    table: Literal["Receipt"]
    RequestId: Text
    Principal: Text
    AgentId: Text
    Action: Action
    Target: Text
    ResourceTenantId: Text
    GrantId: Text
    Revision: int = Field(gt=0)
    Path: Literal["broker", "direct"]
    Session: Text | None = None
    Call: Text | None = None
    Effect: bool
    Version: Text
    Sensitive: bool
    Uncertainty: int = Field(ge=0, le=86400)


class DispatchCheck(Model):
    table: Literal["DispatchCheck"]
    Session: Text
    Call: Text
    Observed: bool


class Decision(Model):
    table: Literal["Broker"]
    Session: Text
    Call: Text
    Principal: Text
    GrantId: Text
    Dispatched: bool
    RequestId: Text | None = None
    Revision: int = Field(gt=0)


class Blob(Model):
    table: Literal["StorageBlobLogs"]
    Principal: Text
    ResourceTenantId: Text
    Action: Action
    Target: Text
    Status: int = Field(ge=100, le=599)


class AgentMetadata(Model):
    agentType: Text
    parentAppId: Text


class Authentication(Model):
    table: Literal["SigninLogs", "AADServicePrincipalSignInLogs"]
    Principal: Text
    AppId: Text
    UserId: Text | None = None
    UniqueTokenIdentifier: Text
    Agent: AgentMetadata | Annotated[str, Field(max_length=256)] | None = None
    Success: bool


class Graph(Model):
    table: Literal["MicrosoftGraphActivityLogs"]
    Principal: Text
    AppId: Text
    UserId: Text | None = None
    SignInActivityId: Text
    Flow: Literal["application", "delegated"]
    Method: Literal["GET"]
    Route: Text
    Status: int = Field(ge=100, le=599)


class Audit(Model):
    table: Literal["AuditLogs"]
    Actor: Text
    Performer: Text | None = None
    Success: bool
    Beneficiary: Text
    Operation: Text
    TargetAgentType: Text
    BlueprintId: Text


class Risk(Model):
    IdentityType: Subject
    RiskLevel: Literal["high", "medium", "low", "hidden", "none", "unknownFutureValue"]
    RiskState: Literal[
        "atRisk",
        "confirmedCompromised",
        "confirmedSafe",
        "remediated",
        "dismissed",
        "none",
        "unknownFutureValue",
    ]


class Snapshot(Risk):
    table: Literal["AADRiskyAgents"]
    RiskLastModifiedDateTime: Time


class Detection(Risk):
    table: Literal["AADAgentRiskEvents"]
    AgentId: Text
    ActivityDateTime: Time
    DetectedDateTime: Time
    LastModifiedDateTime: Time
    RiskEventType: Text


class Link(Model):
    table: Literal["EvidenceLink"]
    RequestId: Text
    DetectionId: Text
    RequestTable: Literal["MicrosoftGraphActivityLogs", "StorageBlobLogs"]
    AgentId: Text
    IdentityType: Subject


class Observation(Model):
    format: Literal["scenar.agent/1"] = "scenar.agent/1"
    source: Literal["synthetic"] = "synthetic"
    partition: Text = "lab"
    directory: Text = "directory-a"
    workspace: Text = "workspace-a"
    Id: Text
    TimeGenerated: Time
    arrived: Time
    data: (
        Inventory
        | Grant
        | Withdrawal
        | Receipt
        | DispatchCheck
        | Decision
        | Blob
        | Authentication
        | Graph
        | Audit
        | Snapshot
        | Detection
        | Link
    ) = Field(discriminator="table")

    @model_validator(mode="after")
    def check_observation(self) -> "Observation":
        if self.TimeGenerated > self.arrived:
            raise ValueError("arrival before observation")
        d = self.data
        if (
            isinstance(d, Detection)
            and not d.ActivityDateTime
            <= d.DetectedDateTime
            <= d.LastModifiedDateTime
            <= self.TimeGenerated
        ):
            raise ValueError("invalid detection times")
        if isinstance(d, Inventory) and d.Until <= self.TimeGenerated:
            raise ValueError("invalid inventory interval")
        if isinstance(d, Grant) and d.Expires <= self.TimeGenerated:
            raise ValueError("invalid grant interval")
        if isinstance(d, Decision) and d.Dispatched != (d.RequestId is not None):
            raise ValueError("dispatch requires a request")
        if isinstance(d, Receipt):
            broker = d.Path == "broker"
            if broker != (d.Session is not None) or broker != (d.Call is not None):
                raise ValueError("session and call require a broker receipt")
        if isinstance(d, Snapshot) and d.RiskLastModifiedDateTime > self.TimeGenerated:
            raise ValueError("future risk state")
        return self


def baseline() -> dict[str, dict]:
    rows = {}

    def add(key: str, offset: int, table: str, *, delay: int = 0, **fields: object) -> None:
        rows[key] = {
            "Id": key,
            "TimeGenerated": NINE + offset,
            "arrived": NINE + offset + delay,
            "data": {"table": table, **fields},
        }

    for suffix in ("a", "b"):
        binding = dict(Principal="principal-" + suffix, AgentId="instance-" + suffix)
        add(
            "inventory-" + suffix,
            -180,
            "Inventory",
            **binding,
            BlueprintId="blue-p",
            BlueprintPrincipalId="principal-p",
            AgentUserId="user-b" if suffix == "b" else None,
            IdentityType="AgentIdentity",
            Revision=1,
            Until=NINE + 900,
        )
        add(
            "grant-" + suffix,
            -120,
            "GNAP",
            **binding,
            Action="PutBlob" if suffix == "a" else "GetBlob",
            Target="daily",
            ResourceTenantId="directory-a",
            Revision=7,
            Expires=NINE + 840,
            Exclusive=True,
            Alternate=False,
        )
    add(
        "audit",
        -160,
        "AuditLogs",
        Actor="admin",
        Performer="directory-service",
        Success=True,
        Beneficiary="principal-a",
        Operation="update-principal",
        TargetAgentType="agenticAppInstance",
        BlueprintId="blue-p",
    )
    for key, second, suffix, action, path in [
        ("publish", 0, "a", "PutBlob", "broker"),
        ("overwrite", 240, "a", "PutBlob", "direct"),
        ("read", 300, "b", "GetBlob", "broker"),
    ]:
        operation = dict(
            Principal="principal-" + suffix,
            Action=action,
            ResourceTenantId="directory-a",
            Target="daily",
        )
        add(key, second, "StorageBlobLogs", **operation, Status=201 if action == "PutBlob" else 200)
        session = dict(Session="session-" + suffix, Call="call-" + key) if path == "broker" else {}
        if session:
            add(
                "decision-" + key,
                second,
                "Broker",
                Principal="principal-" + suffix,
                RequestId=key,
                GrantId="grant-" + suffix,
                Revision=7,
                Dispatched=True,
                **session,
            )
        add(
            "receipt-" + key,
            second,
            "Receipt",
            **operation,
            **session,
            RequestId=key,
            AgentId="instance-" + suffix,
            GrantId="grant-" + suffix,
            Revision=7,
            Path=path,
            Effect=True,
            Version="version-" + key,
            Sensitive=action == "PutBlob",
            Uncertainty=0,
        )
    add(
        "retry",
        180,
        "Broker",
        Principal="principal-a",
        Session="session-a",
        Call="call-retry",
        GrantId="grant-a",
        Dispatched=False,
        Revision=7,
    )
    add(
        "observed-retry",
        181,
        "DispatchCheck",
        Session="session-a",
        Call="call-retry",
        Observed=False,
    )
    add("withdrawal", 120, "Withdrawal", GrantId="grant-a", Revision=7)
    agent = dict(agentType="AgentIdentity", parentAppId="blue-p")
    add(
        "auth",
        48,
        "AADServicePrincipalSignInLogs",
        Principal="principal-a",
        AppId="client-a",
        UniqueTokenIdentifier="opaque-a",
        Agent=json.dumps(agent, separators=(",", ":")),
        Success=True,
    )
    add(
        "auth-b",
        49,
        "SigninLogs",
        Principal="principal-b",
        AppId="client-b",
        UserId="user-b",
        UniqueTokenIdentifier="opaque-b",
        Agent=agent,
        Success=True,
    )
    add(
        "request",
        60,
        "MicrosoftGraphActivityLogs",
        Principal="principal-a",
        AppId="client-a",
        Flow="application",
        SignInActivityId="opaque-a",
        Method="GET",
        Route="directory",
        Status=200,
    )
    common = dict(IdentityType="AgentIdentity", RiskState="atRisk", RiskLevel="high")
    add("instance-a", 150, "AADRiskyAgents", **common, RiskLastModifiedDateTime=NINE + 150)
    add(
        "risk-1",
        660,
        "AADAgentRiskEvents",
        **common,
        AgentId="instance-a",
        ActivityDateTime=NINE + 60,
        DetectedDateTime=NINE + 650,
        LastModifiedDateTime=NINE + 660,
        RiskEventType="example-anomaly",
        delay=60,
    )
    add(
        "link-1",
        720,
        "EvidenceLink",
        RequestId="request",
        DetectionId="risk-1",
        RequestTable="MicrosoftGraphActivityLogs",
        AgentId="instance-a",
        IdentityType="AgentIdentity",
    )
    return rows


def generate(seed: int, output: Path) -> None:
    write_traces(output, "agent-itdr", seed)


def render(seed: int, traces: Traces) -> None:
    rows = baseline()

    def write(name: str, records: list[dict]) -> None:
        observations = [
            Observation.model_validate(row).model_dump_json(exclude_none=True) for row in records
        ]
        traces.add(name, observations, [])

    def change(key: str, **fields: object) -> dict:
        row = deepcopy(rows[key])
        row["data"].update(fields)
        return row

    def replace(name: str, **updates: dict | None) -> None:
        write(name, [row for row in {**rows, **updates}.values() if row is not None])

    base = list(rows.values())
    write("positive", base)
    shuffled = base.copy()
    Random(seed).shuffle(shuffled)
    write("reordered", shuffled)
    write("duplicate", base + [dict(row, arrived=row["arrived"] + 5) for row in base])
    replace("insufficient", **{"receipt-overwrite": None, "link-1": None})
    replace("missing-binding", **{"inventory-a": None})
    replace(
        "ambiguous-principal",
        collision=dict(change("inventory-a", AgentId="instance-c"), Id="inventory-c"),
    )
    replace(
        "benign",
        **{
            "instance-a": change("instance-a", RiskState="remediated"),
            "risk-1": None,
            "link-1": None,
            "withdrawal": None,
        },
    )
    replace(
        "sibling",
        **{
            "instance-a": dict(rows["instance-a"], Id="instance-b"),
            "risk-1": change("risk-1", AgentId="instance-b"),
        },
    )
    replace(
        "wrong-type",
        **{
            "instance-a": change("instance-a", IdentityType="AgentUser"),
            "risk-1": change("risk-1", IdentityType="AgentUser"),
        },
    )
    for field in ("partition", "directory", "workspace"):
        write(
            "other-" + field,
            [
                {**r, field: "elsewhere"} if r["data"]["table"].startswith("AAD") else r
                for r in base
            ],
        )
    replace(
        "delayed",
        **{
            k: dict(rows[k], TimeGenerated=NINE + 61, arrived=NINE + 720)
            for k in ("overwrite", "receipt-overwrite")
        },
    )
    replace(
        "cutoff",
        **{
            "risk-1": dict(rows["risk-1"], arrived=NINE + 801),
            "instance-a": dict(rows["instance-a"], arrived=NINE + 801),
        },
    )
    replace("uncertain", **{"receipt-overwrite": change("receipt-overwrite", Uncertainty=130)})
    replace("expired-inventory", **{"inventory-a": change("inventory-a", Until=NINE + 230)})
    replace(
        "in-flight",
        **{"receipt-overwrite": dict(rows["receipt-overwrite"], TimeGenerated=NINE + 100)},
    )
    replace("wrong-target", overwrite=change("overwrite", Target="other"))
    replace("alternate", **{"grant-a": change("grant-a", Alternate=True)})
    replace("unverified-effect", **{"receipt-overwrite": change("receipt-overwrite", Effect=False)})
    replace("malformed-agent", auth=change("auth", Agent="unparseable"))
    replace(
        "unknown-agent", auth=change("auth", Agent='{"agentType":"unknown","parentAppId":"blue-p"}')
    )
    replace("missing-recorder", **{"observed-retry": None})
    replace("conflicting-recorder", **{"observed-retry": change("observed-retry", Observed=True)})
    replace("failed-signin", auth=change("auth", Success=False))
    replace(
        "different-resource-directory",
        **{
            "overwrite": change("overwrite", ResourceTenantId="other"),
            "receipt-overwrite": change("receipt-overwrite", ResourceTenantId="other"),
        },
    )
    replace("ambiguous-signin", extra=dict(rows["auth"], Id="second-auth"))
    replace("wrong-client", request=change("request", AppId="client-b"))
    replace("wrong-flow", request=change("request", Flow="delegated"))
    replace("wrong-revision", **{"receipt-overwrite": change("receipt-overwrite", Revision=8)})
    replace("unbound-session", **{"decision-publish": None})
    replace("time-only", **{"link-1": None})
    replace(
        "hidden",
        **{
            "instance-a": change("instance-a", RiskLevel="hidden"),
            "risk-1": change("risk-1", RiskLevel="hidden"),
        },
    )
    safe = change("instance-a", RiskState="remediated", RiskLastModifiedDateTime=NINE + 210)
    safe.update(TimeGenerated=NINE + 210, arrived=NINE + 211)
    replace("stale", safe=safe, **{"instance-a": dict(rows["instance-a"], arrived=NINE + 700)})
    replace(
        "conflict",
        conflict=change("instance-a", RiskState="remediated"),
        other=change("risk-1", RiskLevel="low"),
    )
    update = change("risk-1", LastModifiedDateTime=NINE + 731, RiskLevel="medium")
    update.update(TimeGenerated=NINE + 731, arrived=NINE + 740)
    replace(
        "revisions",
        updated=update,
        second=dict(rows["risk-1"], Id="risk-2"),
        link=dict(change("link-1", DetectionId="risk-2"), Id="link-2"),
    )
    replace("expired-grant", **{"grant-a": change("grant-a", Expires=NINE + 230)})
    replace(
        "reassigned-detection",
        changed=dict(update, data={**update["data"], "AgentId": "instance-b"}),
    )
    replace(
        "repeated-snapshot",
        repeated=dict(rows["instance-a"], TimeGenerated=NINE + 152, arrived=NINE + 155),
    )
    replace("late-state", **{"instance-a": dict(rows["instance-a"], arrived=NINE + 702)})
    replace(
        "remediated-later",
        later=dict(
            change("instance-a", RiskState="remediated", RiskLastModifiedDateTime=NINE + 410),
            TimeGenerated=NINE + 410,
            arrived=NINE + 412,
        ),
    )
