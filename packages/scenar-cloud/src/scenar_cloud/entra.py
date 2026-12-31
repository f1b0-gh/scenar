"""Generate redacted, synthetic Microsoft export projections and independent policy facts."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .traces import Traces, write_traces

START = 1800000000
Text = Annotated[str, Field(pattern=r"^[a-zA-Z0-9._/-]{1,128}$")]
Table = Literal[
    "AuditLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "MicrosoftGraphActivityLogs",
    "AzureActivity",
    "StorageBlobLogs",
]
Fact = Literal[
    "committed",
    "exclusive",
    "alternate",
    "mandate_action",
    "mandate_target",
    "revision",
    "may_delegate",
    "approved",
    "before",
    "after",
    "effective",
    "required",
    "sponsors",
    "cutoff",
    "workflow",
    "flow",
    "background",
    "issuer",
    "subject",
    "audience",
    "trusted_issuer",
    "trusted_subject",
    "trusted_audience",
    "version",
    "configured",
    "instances",
    "allowed",
    "sensitive",
    "scheduled",
    "relationship",
    "rotation",
    "managed",
    "workload",
    "credential",
    "scope",
    "role",
    "agent_type",
]


class Export(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    format: Literal["scenar.entra/1"] = "scenar.entra/1"
    partition: Text = "lab"
    source: Literal["synthetic"] = "synthetic"
    table: Table
    Id: Text
    TenantId: Text = "workspace-a"
    AadTenantId: Text = "directory-a"
    ResourceTenantId: Text | None = "directory-a"
    TimeGenerated: int
    arrived: int
    ServicePrincipalId: Text | None = "agent-a"
    AgentId: Text | None = "instance-a"
    BlueprintId: Text | None = "blue-a"
    BeneficiaryId: Text | None = None
    KeyId: Text | None = None
    SignInActivityId: Text | None = None
    UniqueTokenIdentifier: Text | None = None
    OperationName: str
    Target: Text = "reports/daily.csv"
    Status: int = 200
    facts: dict[Fact, Text] = Field(default_factory=dict)


def baseline(seed: int) -> dict[str, list[dict]]:
    def row(table: Table, op: str, idx: int = 1, **updates) -> dict:
        at = START + idx
        ident = hashlib.sha256(f"{seed}/{table}/{op}/{idx}".encode()).hexdigest()[:24]
        return Export(
            table=table, OperationName=op, Id=ident, TimeGenerated=at, arrived=at, **updates
        ).model_dump(exclude_none=True)

    def audit(op: str, **facts: str) -> list[dict]:
        target = {
            "Add service principal": "directory/child",
            "Update agent blueprint": "blueprints/blue-a",
            "Add app role assignment": "graph/permissions",
            "Create agent identity": "directory/child",
            "Update federated identity": "trust/workload",
        }[op]
        return [row("AuditLogs", op, Target=target, BeneficiaryId="agent-b", facts=facts)]

    def blob(**facts: str) -> list[dict]:
        return [row("StorageBlobLogs", "PutBlob", Status=201, facts=facts)]

    flow = []
    for i, context in enumerate(["delegated", "application"]):
        flow.append(
            row(
                "SigninLogs" if i == 0 else "AADServicePrincipalSignInLogs",
                "SignIn",
                2 * i + 1,
                UniqueTokenIdentifier=f"link-{i}",
                facts={"flow": context},
            )
        )
        flow.append(
            row(
                "MicrosoftGraphActivityLogs",
                "GET",
                2 * i + 2,
                SignInActivityId=f"link-{i}",
                Target="directory/users",
                facts={"workflow": "job-a", "background": "no"},
            )
        )
    return {
        "sign-in-after-withdrawal": [
            row(
                "AADServicePrincipalSignInLogs",
                "SignIn",
                facts={
                    "committed": str(START),
                    "exclusive": "yes",
                    "alternate": "no",
                    "revision": "3",
                    "agent_type": "agent",
                },
            )
        ],
        "operation-outside-mandate": blob(
            mandate_action="PutBlob", mandate_target="reports/weekly.csv", revision="2"
        ),
        "undelegated-identity-creation": audit(
            "Add service principal", may_delegate="no", approved="no"
        ),
        "graph-grant-expansion": audit(
            "Add app role assignment", before="read", after="read.write", effective="yes"
        ),
        "self-role-assignment": [
            row(
                "AzureActivity",
                "roleAssignments/write",
                BeneficiaryId="agent-a",
                Target="reports",
                facts={
                    "approved": "no",
                    "scope": "reports",
                    "role": "contributor",
                    "effective": "yes",
                },
            )
        ],
        "new-credential-use": [
            row(
                "AuditLogs",
                "Add application credential",
                ServicePrincipalId="admin",
                AgentId=None,
                BeneficiaryId="agent-a",
                KeyId="key-new",
                Target="apps/agent-a",
                facts={"rotation": "no"},
            ),
            row(
                "AADServicePrincipalSignInLogs",
                "SignIn",
                2,
                KeyId="key-new",
                BeneficiaryId="agent-a",
            ),
        ],
        "managed-identity-drift": [
            row("AADManagedIdentitySignInLogs", "SignIn", UniqueTokenIdentifier="managed-link"),
            row(
                "MicrosoftGraphActivityLogs",
                "GET",
                2,
                SignInActivityId="managed-link",
                Target="directory/users",
                facts={"workload": "pod-a", "allowed": "directory/groups", "approved": "no"},
            ),
        ],
        "blueprint-expansion": audit(
            "Update agent blueprint",
            before="read",
            after="read.write",
            configured="read.write",
            effective="yes",
            instances="3",
        ),
        "unapproved-blueprint": audit("Create agent identity", version="5", allowed="blue-b"),
        "missing-sponsor": blob(sponsors="0", required="yes", cutoff=str(START), version="2"),
        "delegated-to-application": flow,
        "unexpected-tenant": [
            row(
                "StorageBlobLogs",
                "GetBlob",
                ResourceTenantId="directory-b",
                facts={"relationship": "forbidden"},
            )
        ],
        "federated-trust-drift": audit(
            "Update federated identity",
            issuer="idp-a",
            subject="repo-a",
            audience="app-a",
            trusted_issuer="idp-b",
            trusted_subject="repo-a",
            trusted_audience="app-a",
            approved="no",
        ),
        "directory-enumeration": [
            row(
                "MicrosoftGraphActivityLogs",
                "GET",
                i,
                Target="directory/" + x,
                facts={"scheduled": "no"},
            )
            for i, x in enumerate(["users", "groups", "applications"], 1)
        ],
        "sensitive-convergence": [
            row(
                "StorageBlobLogs",
                "GetBlob",
                i,
                ServicePrincipalId=f"agent-{i}",
                AgentId=f"instance-{i}",
                facts={"sensitive": "yes", "scheduled": "no"},
            )
            for i in range(1, 4)
        ],
    }


# A control changes an observed or inventory fact. No policy answer is exported.
CONTROLS = {
    "sign-in-after-withdrawal": ("alternate", "yes"),
    "operation-outside-mandate": ("mandate_target", "reports/daily.csv"),
    "undelegated-identity-creation": ("approved", "yes"),
    "graph-grant-expansion": ("effective", "no"),
    "self-role-assignment": ("ServicePrincipalId", "admin"),
    "new-credential-use": ("rotation", "yes"),
    "managed-identity-drift": ("approved", "yes"),
    "blueprint-expansion": ("after", "read"),
    "unapproved-blueprint": ("allowed", "blue-a"),
    "missing-sponsor": ("sponsors", "1"),
    "delegated-to-application": ("background", "yes"),
    "unexpected-tenant": ("relationship", "approved"),
    "federated-trust-drift": ("approved", "yes"),
    "directory-enumeration": ("scheduled", "yes"),
    "sensitive-convergence": ("scheduled", "yes"),
}


# Only facts observable in the exported system belong in the public view.
OBSERVATIONS = {
    "scope",
    "role",
    "before",
    "after",
    "issuer",
    "subject",
    "audience",
    "version",
    "configured",
    "instances",
    "workflow",
    "flow",
    "credential",
    "workload",
    "agent_type",
    "sponsors",
    "revision",
    "committed",
    "managed",
}


def generate(seed: int, output: Path) -> None:
    write_traces(output, "entra", seed)


def render(seed: int, traces: Traces) -> None:
    anchor = Export(
        table="AuditLogs",
        OperationName="Inventory snapshot",
        TimeGenerated=START,
        arrived=START,
        Id="snapshot",
        ServicePrincipalId="admin",
        AgentId=None,
        BlueprintId=None,
        Target="directory",
    ).model_dump_json(exclude_none=True)
    for name, rows in baseline(seed).items():

        def write(case: str, items: list[dict], family: str = name) -> None:
            observations = [anchor]
            context = []
            for item in items:
                row = Export.model_validate(item)
                context.append({k: v for k, v in row.facts.items() if k not in OBSERVATIONS})
                row.facts = {k: v for k, v in row.facts.items() if k in OBSERVATIONS}
                observations.append(row.model_dump_json(exclude_none=True, exclude_unset=True))
            traces.add(f"{family}/{case}", observations, context)

        write("positive", rows)
        key, value = CONTROLS[name]
        index = 0 if name == "new-credential-use" else len(rows) - 1

        def changed(
            val: str | None, rows: list[dict] = rows, index: int = index, key: str = key
        ) -> list[dict]:
            items = [{**x, "facts": x["facts"].copy()} for x in rows]
            target = items[index] if key == "ServicePrincipalId" else items[index]["facts"]
            if val is None:
                del target[key]
            else:
                target[key] = val
            return items

        write("benign", changed(value))
        write("insufficient", changed(None))
        write("duplicate", [*rows, {**rows[-1], "arrived": START + 12}])
        write("delayed", [*rows[:-1], {**rows[-1], "arrived": START + 600}])
        write("reordered", [{**r, "arrived": START + 10 + i} for i, r in enumerate(reversed(rows))])
        if name == "new-credential-use":
            write("other-user", [rows[0], {**rows[1], "ServicePrincipalId": "agent-b"}])
            write("other-key", [rows[0], {**rows[1], "KeyId": "key-old"}])
        if name == "self-role-assignment":
            write("approved", [{**rows[0], "facts": {**rows[0]["facts"], "approved": "yes"}}])
        if name == "delegated-to-application":
            write("ambiguous", [rows[0], {**rows[0], "Id": "second-sign-in"}, *rows[1:]])
            write(
                "other-workflow",
                [*rows[:-1], {**rows[-1], "facts": {"workflow": "job-b", "background": "no"}}],
            )
            write("other-directory", [{**rows[0], "AadTenantId": "directory-b"}, *rows[1:]])
            write(
                "noninteractive",
                [{**rows[0], "table": "AADNonInteractiveUserSignInLogs"}, *rows[1:]],
            )
        if name in ("directory-enumeration", "sensitive-convergence"):
            write("missing", rows[:-1])
            write(
                "outside-window",
                [*rows[:-1], {**rows[-1], "TimeGenerated": START + 122, "arrived": START + 122}],
            )
            write(
                "repeat",
                [
                    rows[0],
                    rows[1],
                    {
                        **rows[0],
                        "Id": "another-record",
                        "TimeGenerated": START + 3,
                        "arrived": START + 3,
                    },
                ],
            )
            write("other-directory", [*rows[:-1], {**rows[-1], "AadTenantId": "directory-b"}])
        if name == "sign-in-after-withdrawal":
            write("same-time", [{**rows[0], "TimeGenerated": START}])
            write("failed", [{**rows[0], "Status": 403}])
        if name == "blueprint-expansion":
            for case, updates in [
                ("only-configured", {"effective": "no"}),
                ("no-inheritance", {"configured": "read"}),
            ]:
                write(case, [{**rows[0], "facts": {**rows[0]["facts"], **updates}}])
        if name == "operation-outside-mandate":
            write(
                "wrong-action",
                [
                    {
                        **rows[0],
                        "facts": {
                            "mandate_action": "GetBlob",
                            "mandate_target": rows[0]["Target"],
                            "revision": "2",
                        },
                    }
                ],
            )
        if name == "graph-grant-expansion":
            write("unchanged", [{**rows[0], "facts": {**rows[0]["facts"], "after": "read"}}])
