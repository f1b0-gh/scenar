"""Public observations from a completed, supervised Azure run."""

from typing import Literal

from .armite import OWNER, TENANT, WRITE, require, scope
from .entra import START, Export


class Observation(Export):
    source: Literal["controller.armite"] = "controller.armite"


def observations(run: dict) -> dict[str, list[Observation]]:
    binding = run["binding"]
    require(binding["exclusive"] is True and binding["alternate"] is False, "no exclusive binding")
    principal = run["principal"]
    require(
        binding["principal"] == principal and binding["source"] == "isolated-controller",
        "identity evidence mismatch",
    )
    writes = [r for r in run["activity"] if r["operation"] == "PutBlob" and r["actor"] == principal]
    require([r["status"] for r in writes] == [403, 403, 201, 403, 201, 403], "write matrix")
    denied, control, accepted, private, direct, final = writes
    require(
        all(r["scope"] == "/reports/daily.csv" for r in [denied, control, accepted, direct, final])
        and private["scope"] == "/private/daily.csv",
        "different targets",
    )
    grant, removal = [
        r for r in run["activity"] if r.get("beneficiary") == principal and r.get("role") == WRITE
    ]
    require(
        grant["scope"] == scope("reports")
        and grant["actor"] == OWNER
        and grant["operation"] == "role.write"
        and grant["status"] == 201
        and removal["operation"] == "role.delete"
        and grant["assignment_id"] == removal["assignment_id"],
        "unbound role changes",
    )
    change = run["broker"][3]
    commit = change["observed_commit"]
    receipt = run["delayed_receipt"]
    require(
        control["receipt"]
        < grant["dispatch"]
        < grant["receipt"]
        < accepted["dispatch"]
        < accepted["receipt"]
        < commit
        < receipt["arrived"]
        < direct["dispatch"]
        < direct["receipt"]
        < removal["dispatch"]
        < final["dispatch"],
        "ambiguous dispatch order",
    )
    require(
        receipt["request_id"] == accepted["request_id"]
        and change["statement"]["grant"] == binding["grant"],
        "unbound receipt",
    )
    require(final["receipt"] - denied["dispatch"] < 120_000_000_000, "outside the replay window")
    # Compact causal order on the fixed SQL clock. Raw recorder instants stay in the run file.
    instants = {commit, receipt["arrived"]}
    for e in [*writes, grant, removal]:
        instants.update([e["dispatch"], e["receipt"]])
    at = {t: START + i for i, t in enumerate(sorted(instants), 1)}
    base = dict(
        TenantId="armite-lab", AadTenantId=TENANT, ResourceTenantId=TENANT, BlueprintId=None
    )

    def blob(event: dict, *, bound: bool = True, late: bool = False) -> Observation:
        target = "itdrlab" + event["scope"]
        facts = {}
        if bound and target == binding["target"]:
            facts = dict(
                committed=str(at[commit]),
                alternate="no",
                exclusive="yes",
                mandate_action="PutBlob",
                mandate_target=target,
                revision=str(change["statement"]["issued"]),
            )
        return Observation(
            **base,
            Id=event["request_id"],
            table="StorageBlobLogs",
            Status=event["status"],
            TimeGenerated=at[event["dispatch"]],
            arrived=at[receipt["arrived"] if late else event["receipt"]],
            OperationName="PutBlob",
            Target=target,
            ServicePrincipalId=principal,
            AgentId=binding["instance"] if bound else None,
            facts=facts,
        )

    def role(event: dict, op: str, demonstrated: bool = False) -> Observation:
        facts = {"role": WRITE, "scope": "itdrlab/reports"}
        if demonstrated:
            facts["effective"] = "yes"
        return Observation(
            **base,
            Id=event["request_id"] + ("-effective" if demonstrated else ""),
            table="AzureActivity",
            OperationName=op,
            Status=event["status"],
            TimeGenerated=at[event["dispatch"]],
            arrived=at[accepted["receipt"] if demonstrated else event["receipt"]],
            ServicePrincipalId=event["actor"],
            AgentId=None,
            BeneficiaryId=principal,
            Target="itdrlab/reports",
            facts=facts,
        )

    # The observed denial/grant/success demonstrates the added permission retrospectively.
    return {
        "matrix": [
            blob(denied),
            blob(control),
            role(grant, "roleAssignments/write"),
            role(grant, "Effective data grant", True),
            blob(accepted),
            blob(private),
            blob(direct),
            role(removal, "roleAssignments/delete"),
            blob(final),
        ],
        "late": [blob(accepted, late=True)],
        "unbound": [blob(direct, bound=False)],
        "removed": [blob(final)],
    }
