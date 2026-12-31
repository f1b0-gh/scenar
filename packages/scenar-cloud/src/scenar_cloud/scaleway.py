"""Observe API key persistence across a simulated grant withdrawal."""

import hashlib
import os
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from scenar.io import canonical, write_json

from . import mockway
from .bundle import PRIVATE, SCW, Record, cloud_manifest

Ref = Annotated[str, Field(pattern=r"^[a-f0-9]{24}$")]
Outcome = Literal["credential_removed", "credential_persisted"]


class Withdrawal(Record):
    source: Literal["simulated"] = "simulated"
    key_ref: Ref


class Observation(Record):
    schema_id: Literal["scenar/cloud/iam/v1"] = "scenar/cloud/iam/v1"
    source: Literal["mockway"] = "mockway"
    application_ref: Ref
    permission_set: mockway.Permission
    before: list[Ref]
    withdrawal: Withdrawal
    after_withdrawal: list[Ref]
    after_remediation: list[Ref]


class Protocol(Record):
    schema_id: Literal["scenar/cloud/scaleway-iam/v1"] = "scenar/cloud/scaleway-iam/v1"
    seed: int = Field(ge=0, le=2**63 - 1)
    expected: dict[Ref, Outcome]
    mockway_sha256: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    enforcement: Literal["unverified"] = "unverified"


def _ref(seed: int, name: str) -> str:
    return hashlib.sha256(canonical(["scaleway-iam", seed, name])).hexdigest()[:24]


def _plan(seed: int, mockway_sha256: str | None) -> Protocol:
    cases: list[Outcome] = ["credential_removed", "credential_persisted"]
    if int(_ref(seed, "order"), 16) % 2:
        cases.reverse()
    return Protocol(
        seed=seed,
        mockway_sha256=mockway_sha256,
        expected={_ref(seed, str(i)): case for i, case in enumerate(cases)},
    )


def _observe(port: int, protocol: Protocol, ref: str) -> Observation:
    with mockway.provision(port, f"scenar-{ref}") as (app, permission):
        key = app.create_key()
        control = app.create_key()
        aliases = {key: _ref(protocol.seed, ref + "-a"), control: _ref(protocol.seed, ref + "-b")}

        def read() -> list[str]:
            return sorted(aliases[k] for k in app.inventory())

        before = read()
        withdrawal = Withdrawal(key_ref=aliases[key])
        if protocol.expected[ref] == "credential_removed":
            app.delete_key(key)
        after = read()
        if aliases[key] in after:
            app.delete_key(key)
        final = read()
        return Observation(
            application_ref=ref,
            permission_set=permission,
            before=before,
            withdrawal=withdrawal,
            after_withdrawal=after,
            after_remediation=final,
        )


def _check(row: Observation, protocol: Protocol) -> None:
    ref = row.application_ref
    key = _ref(protocol.seed, ref + "-a")
    control = _ref(protocol.seed, ref + "-b")
    both = sorted([key, control])
    expected = both if protocol.expected[ref] == "credential_persisted" else [control]
    if (
        row.before != both
        or row.withdrawal.key_ref != key
        or row.after_withdrawal != expected
        or row.after_remediation != [control]
    ):
        raise ValueError("Cloud observations disagree with the planned key lifecycle")


def _encode(rows: list[Observation]) -> bytes:
    return b"".join(canonical(row.model_dump()) + b"\n" for row in rows)


def generate(port: int, seed: int, output: Path) -> None:
    protocol = _plan(seed, os.environ.get("SCENAR_MOCKWAY_SHA256"))
    if output.exists() or output.is_symlink():
        raise FileExistsError("Output already exists")
    mockway.require_empty(port)
    output.mkdir(mode=0o700, parents=True)
    write_json(output / PRIVATE, protocol.model_dump())
    rows = []
    for ref in protocol.expected:
        row = _observe(port, protocol, ref)
        _check(row, protocol)
        rows.append(row)
    (output / "public").mkdir()
    (output / SCW).write_bytes(_encode(rows))
    write_json(output / "manifest.json", cloud_manifest(output).model_dump(by_alias=True))


def verify(root: Path) -> None:
    protocol = Protocol.model_validate_json((root / PRIVATE).read_bytes())
    raw = (root / SCW).read_bytes()
    rows = [Observation.model_validate_json(line) for line in raw.splitlines()]
    if (
        protocol != _plan(protocol.seed, protocol.mockway_sha256)
        or [r.application_ref for r in rows] != list(protocol.expected)
        or raw != _encode(rows)
    ):
        raise ValueError("Invalid cloud experiment or public observations")
    for row in rows:
        _check(row, protocol)
