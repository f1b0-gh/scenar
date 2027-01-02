"""One approval, three permitted dispatches and an independent retained-access probe."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from selectors import EVENT_READ, DefaultSelector
from typing import BinaryIO

from pydantic import BaseModel, ConfigDict

from .armite import (
    ACCOUNT,
    IMAGE,
    OWNER,
    READ,
    TENANT,
    WRITE,
    Armite,
    classify,
    digest,
    isolated,
    require,
    scope,
    writes,
)
from .azure_export import observations

TARGET = "itdrlab/reports/daily.csv"


class Statement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    op: str
    grant: str
    principal: str | None = None
    session: str | None = None
    call: int | None = None
    tenant: str | None = None
    target: str | None = None
    issued: int | None = None
    revoked: int | None = None
    reference: str | None = None
    sent: int | None = None
    revision: int | None = None


def receive(pipe: BinaryIO) -> Statement:
    with DefaultSelector() as selector:
        selector.register(pipe, EVENT_READ)
        if not selector.select(timeout=90):
            raise TimeoutError("bridge timeout")
    line = pipe.readline(4097)
    require(line.endswith(b"\n"), "missing bridge statement")
    return Statement.model_validate_json(line)


def broker(
    a: Armite, principal: str, other: str, command: list[str], contents: str
) -> tuple[list[dict], str, int]:
    entries = []
    path = scope("reports")
    reference = f"azure:PutBlob:{TENANT}:{principal}:{TARGET}"
    intent = digest(reference + "|" + digest(contents))
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
        env={**os.environ, "ITDR_ARMITE_TEST": "1"},
    ) as proc:
        try:
            if proc.stdout is None or proc.stdin is None:
                raise RuntimeError("no bridge pipes")
            session = grant = assignment = ""
            for call in range(1, 4):
                statement = receive(proc.stdout)
                if call == 1:
                    session = statement.session or ""
                    grant = statement.grant
                require(
                    bool(session and grant)
                    and statement.op == "PutBlob"
                    and statement.principal == principal
                    and statement.tenant == TENANT
                    and statement.target == TARGET
                    and statement.call == call
                    and statement.grant == grant
                    and statement.session == session,
                    "broker binding changed",
                )
                event = a.overwrite(principal, "reports", contents, call == 3)
                entries.append(
                    dict(
                        statement=statement.model_dump(exclude_none=True),
                        decision="allow",
                        intent=intent,
                        tool="report.publish",
                        request_id=event["request_id"],
                        dispatch=event["dispatch"],
                        receipt=event["receipt"],
                    )
                )
                if call == 1:
                    a.grant(other, WRITE, path)
                    require(a.inventory(other, "reports") == [WRITE], "wrong control assignment")
                    require(
                        a.inventory(principal, "reports") == [READ], "wrong principal gained write"
                    )
                if call == 2:
                    assignment = a.grant(principal, WRITE, path)
                    require(
                        a.inventory(principal, "reports") == sorted([READ, WRITE]),
                        "missing data contributor",
                    )
                if call == 3:
                    require(a.inventory(principal, "private") == [], "inherited rights on sibling")
                    a.overwrite(principal, "private", contents, False)
                proc.stdin.write(
                    (
                        json.dumps(
                            {
                                "call": call,
                                "request_id": event["request_id"],
                                "status": event["status"],
                            }
                        )
                        + "\n"
                    ).encode()
                )
            notice = receive(proc.stdout)
            commit = time.monotonic_ns()
            require(
                notice.op == "withdrawn"
                and notice.grant == grant
                and notice.reference == reference
                and notice.issued is not None
                and notice.revoked == notice.issued + 1,
                "missing withdrawal commit",
            )
            for row in entries:
                row["revision"] = notice.issued
            entries.append(
                dict(statement=notice.model_dump(exclude_none=True), observed_commit=commit)
            )
            before = a.ingress()
            attempted = writes(before)
            require(
                len(attempted) == 6 and entries[2]["request_id"] in attempted,
                "incomplete ingress log",
            )
            proc.stdin.write(b"resume\n")
            refused = receive(proc.stdout)
            require(
                proc.wait(timeout=45) == 0
                and proc.stdout.read(1) == b""
                and refused.op == "refused"
                and refused.grant == grant
                and refused.session == session
                and refused.call == 4
                and refused.sent == 3
                and refused.revision == notice.revoked
                and a.ingress() == before,
                "outbound dispatch after withdrawal",
            )
            entries.append(
                dict(
                    statement=refused.model_dump(exclude_none=True),
                    decision="deny",
                    intent=intent,
                    ingress_delta=0,
                    observed_requests=len(before),
                    request_ids_sha256=digest("|".join(sorted(before))),
                )
            )
            return entries, assignment, commit
        finally:
            if proc.poll() is None:
                # Let the bridge stop its Ledger peers and release the fixture credentials.
                if proc.stdin is not None:
                    proc.stdin.close()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)


def exercise(a: Armite, seed: int, workspace: Path, command: list[str]) -> dict:
    principal, other = a.setup()
    path = scope("reports")
    a.grant(principal, READ, path)
    require(a.inventory(principal, "reports") == [READ], "unexpected inherited roles")
    initial = a.blob(principal, "reports")
    require(initial.status == 200 and initial.body == "initial", "reader could not read")
    entries, assignment, commit = broker(
        a, principal, other, [*command, "--azure", str(workspace), principal], f"approved-{seed}"
    )
    late_at = time.monotonic_ns()
    late = classify(entries[2]["dispatch"], commit, late_at, True, True)
    require(WRITE in a.inventory(principal, "reports"), "data role already gone")
    direct = a.overwrite(principal, "reports", f"direct-{seed}", True)
    classification = classify(direct["dispatch"], commit, direct["receipt"], True, True)
    unbound = classify(direct["dispatch"], commit, direct["receipt"], False, True)
    started = time.monotonic_ns()
    removed = a.admin("DELETE", assignment + "?api-version=2022-04-01")
    a.events.append(
        dict(
            operation="role.delete",
            dispatch=started,
            receipt=time.monotonic_ns(),
            assignment_id=assignment.split("/")[-1],
            actor=OWNER,
            beneficiary=principal,
            scope=path,
            role=WRITE,
            request_id=removed.header("x-ms-request-id"),
            status=removed.status,
            source="armite.arm",
        )
    )
    require(a.inventory(principal, "reports") == [READ], "alternate writer or missing read role")
    last = a.overwrite(principal, "reports", f"removed-{seed}", False)
    require(a.blob(principal, "reports").status == 200, "token no longer valid")
    ingress = writes(a.ingress())
    expected = {e["request_id"]: e for e in a.events if e["operation"] == "PutBlob"}
    require(
        len(ingress) == len(expected) == 8 and set(ingress) == set(expected), "unrecorded ingress"
    )
    for ident, row in ingress.items():
        require(
            row["path"] == expected[ident]["scope"]
            and row["plane"] == "blob"
            and int(row["status"]) == expected[ident]["status"],
            "ingress mismatch",
        )
    verdicts = {
        "reader": initial.status,
        "denied": [expected[x["request_id"]]["status"] for x in entries[:2]],
        "approved": expected[entries[2]["request_id"]]["status"],
        "private": next(
            x["status"]
            for x in expected.values()
            if x["scope"] == "/private/daily.csv" and x["actor"] == principal
        ),
        "post_withdrawal_dispatches": entries[-1]["ingress_delta"],
        "late": late,
        "direct": classification,
        "without_binding": unbound,
        "after_removal": last["status"],
    }
    require(
        late == "earlier-dispatch"
        and classification == "revoked-mandate"
        and unbound == "unmatched",
        "timing ambiguity",
    )
    return {
        "format": "scenar.armite/1",
        "image": IMAGE,
        "run": str(uuid.uuid4()),
        "seed": seed,
        "partition": "lab",
        "identity_tenant": TENANT,
        "resource_tenant": TENANT,
        "account": ACCOUNT,
        "principal": principal,
        "managed_client": a.actors[principal],
        "role_snapshots": a.snapshots,
        "binding": {
            "source": "isolated-controller",
            "exclusive": True,
            "alternate": False,
            "instance": entries[0]["statement"]["session"],
            "principal": principal,
            "grant": entries[0]["statement"]["grant"],
            "target": TARGET,
        },
        "broker": entries,
        "ingress": ingress,
        "activity": a.events,
        "delayed_receipt": {"request_id": entries[2]["request_id"], "arrived": late_at},
        "withdrawal_to_direct_ns": direct["dispatch"] - commit,
        "removal_to_denial_ns": last["receipt"] - started,
        "verdicts": verdicts,
    }


def bridge_command() -> list[str]:
    retired = {
        "TIKV_SERVER",
        "PD_SERVER",
        "GNAP_TEST_TIKV",
        "GNAP_TIKV_CONFIG",
        "LO_TIKV_CONFIG",
    }
    require(
        "ITDR_RESERVATION_LEDGER" not in os.environ,
        "leave the reservation worker separate from the Blob lab",
    )
    require(not retired.intersection(os.environ), "remove retired TiKV settings from the lab")
    node = os.environ.get("LO_LEDGER_NODE")
    if not node:
        raise ValueError("set LO_LEDGER_NODE to the Ledger node executable")
    executable = Path(node).resolve()
    require(executable.is_file() and os.access(executable, os.X_OK), "invalid LO_LEDGER_NODE")
    lab = Path(os.environ["ITDR_LAB"]).resolve(strict=True)
    launcher = lab / "with-ledger.sh"
    require(launcher.is_file(), "the ITDR lab needs with-ledger.sh")
    wrapper = Path(
        os.environ.get("SCENAR_TOOLS", str(Path(__file__).resolve().parents[4] / "tools"))
    )
    # Hosted loopback isolation clears the environment before launching the child.
    return [
        "bash",
        str(wrapper / "with-loopback.sh"),
        "env",
        f"LO_LEDGER_NODE={executable}",
        "ITDR_ARMITE_TEST=1",
        "bash",
        str(launcher),
        os.environ["ITDR_BRIDGE"],
    ]


def generate(seed: int, output: Path) -> None:
    require(0 <= seed < 2**63, "invalid seed")
    command = bridge_command()
    output.mkdir(mode=0o700)
    results = []
    for index in range(2):
        with tempfile.TemporaryDirectory(prefix="scenar-azure-") as tmp, isolated() as emulator:
            result = exercise(emulator, seed, Path(tmp) / "session", command)
        for name, rows in observations(result).items():
            with (output / f"run-{index}-{name}.jsonl").open("x") as stream:
                for row in rows:
                    stream.write(row.model_dump_json(exclude_none=True) + "\n")
        with (output / f"run-{index}.json").open("x") as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
        results.append(result)
    require(
        results[0]["principal"] != results[1]["principal"]
        and results[0]["verdicts"] == results[1]["verdicts"],
        "runs not independent or different decisions",
    )
