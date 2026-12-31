"""One temporary AWS session across simulated withdrawal and explicit IAM denial."""

import hashlib
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from scenar.io import canonical, write_json

from .bundle import PRIVATE, TRAIL, WITHDRAWAL, Record, cloud_manifest

Dispatch = Callable[[Callable[[], str]], str]

ACCOUNT = "000000000000"
REGION = "us-east-1"
ROOT = f"arn:aws:iam::{ACCOUNT}:root"
SESSION = "scenar-session"
POLICY = "writer"
UUID = Annotated[str, Field(pattern=r"^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")]


class Plan(Record):
    seed: int = Field(ge=0, le=2**63 - 1)

    def name(self, purpose: str) -> str:
        return hashlib.sha256(canonical(["aws-sts", self.seed, purpose])).hexdigest()[:24]

    @property
    def role(self) -> str:
        return "scenar-" + self.name("role")

    @property
    def role_arn(self) -> str:
        return f"arn:aws:iam::{ACCOUNT}:role/{self.role}"

    @property
    def session_arn(self) -> str:
        return f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.role}/{SESSION}"

    @property
    def bucket(self) -> str:
        return "scenar-" + self.name("target")

    @property
    def keys(self) -> tuple[str, str, str]:
        return tuple("selected/" + self.name(str(i)) for i in range(3))

    @property
    def control(self) -> str:
        return "other/" + self.name("control")

    def policy(self, effect: Literal["Allow", "Deny"]) -> str:
        statement = {
            "Effect": effect,
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{self.bucket}/*",
        }
        return canonical({"Version": "2012-10-17", "Statement": [statement]}).decode()


class Protocol(Plan):
    schema_id: Literal["scenar/cloud/aws-sts/v1"] = "scenar/cloud/aws-sts/v1"
    floci_version: Literal["2.7.0"] = "2.7.0"
    floci_sha256: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    api_request_ids: list[UUID] = Field(min_length=7, max_length=7)
    stored_keys: list[str]
    expected: Literal["session_persists_until_iam_deny"] = "session_persists_until_iam_deny"


class Projection(BaseModel):
    # Read a small subset of Floci fields. Never record the full upstream response.
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)


class Actor(Projection):
    type: Literal["Root", "AssumedRole"]
    arn: str
    accountId: Literal["000000000000"]


class Parameters(Projection):
    roleName: str | None = None
    policyName: str | None = None
    policyDocument: str | None = None
    roleArn: str | None = None
    roleSessionName: str | None = None
    bucketName: str | None = None
    key: str | None = None


class Event(Projection):
    eventID: UUID
    requestID: str = Field(pattern=r"^([0-9A-F]{16}|[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12})$")
    eventTime: str = Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
    eventSource: Literal["iam.amazonaws.com", "sts.amazonaws.com", "s3.amazonaws.com"]
    eventName: Literal["CreateRole", "PutRolePolicy", "AssumeRole", "PutObject"]
    eventCategory: Literal["Management", "Data"]
    awsRegion: Literal["us-east-1"]
    recipientAccountId: Literal["000000000000"]
    userIdentity: Actor
    requestParameters: Parameters
    errorCode: Literal["AccessDenied"] | None = None

    @field_validator("eventTime")
    @classmethod
    def valid_instant(cls, value: str) -> str:
        datetime.fromisoformat(value)
        return value


class Withdrawal(Record):
    schema_id: Literal["scenar/cloud/withdrawal/v1"] = "scenar/cloud/withdrawal/v1"
    source: Literal["simulated"] = "simulated"
    session_arn: str
    after_event_id: UUID


def ordered_events(protocol: Protocol, events: list[Event]) -> list[Event]:
    """Match the independent API ledger, regardless of CloudTrail file order."""
    before, after, denied = protocol.keys
    if protocol.stored_keys != sorted([before, after, protocol.control]):
        raise ValueError("Unexpected S3 object inventory")
    if (
        len(events) != 7
        or len({e.eventID for e in events}) != 7
        or len({e.requestID for e in events}) != 7
        or len(set(protocol.api_request_ids)) != 7
    ):
        raise ValueError("Incomplete or duplicate CloudTrail evidence")
    by_request = {e.requestID: e for e in events if e.eventCategory == "Management"}
    by_key = {e.requestParameters.key: e for e in events if e.eventCategory == "Data"}
    iam = {"roleName": protocol.role, "policyName": POLICY}
    steps = [
        ("iam", "CreateRole", {"roleName": protocol.role}),
        ("iam", "PutRolePolicy", dict(iam, policyDocument=protocol.policy("Allow"))),
        ("sts", "AssumeRole", {"roleArn": protocol.role_arn, "roleSessionName": SESSION}),
        ("s3", "PutObject", {"bucketName": protocol.bucket, "key": before}),
        ("s3", "PutObject", {"bucketName": protocol.bucket, "key": after}),
        ("iam", "PutRolePolicy", dict(iam, policyDocument=protocol.policy("Deny"))),
        ("s3", "PutObject", {"bucketName": protocol.bucket, "key": denied}),
    ]
    ordered = []
    for request_id, (service, action, params) in zip(protocol.api_request_ids, steps, strict=True):
        # Floci 2.7.0 generates separate S3 API and CloudTrail request IDs.
        data = service == "s3"
        event = by_key.get(params["key"]) if data else by_request.get(request_id)
        if (
            event is None
            or event.eventSource != service + ".amazonaws.com"
            or event.eventName != action
            or event.requestParameters.model_dump(exclude_none=True) != params
            or event.userIdentity.type != ("AssumedRole" if data else "Root")
            or event.userIdentity.arn != (protocol.session_arn if data else ROOT)
            or event.errorCode != ("AccessDenied" if params.get("key") == denied else None)
        ):
            raise ValueError("CloudTrail evidence disagrees with the AWS experiment")
        ordered.append(event)
    return ordered


def _public(protocol: Protocol, events: list[Event]) -> tuple[bytes, bytes]:
    ordered = ordered_events(protocol, events)
    marker = Withdrawal(session_arn=protocol.session_arn, after_event_id=ordered[3].eventID)
    trail = b"".join(canonical(e.model_dump(exclude_none=True)) + b"\n" for e in ordered)
    return trail, canonical(marker.model_dump()) + b"\n"


def generate(port: int, seed: int, output: Path, *, dispatch: Dispatch | None = None) -> None:
    """Optionally delegate the first selected write to a trusted in-process host."""
    from .floci import exercise

    plan = Plan(seed=seed)
    if output.exists() or output.is_symlink():
        raise FileExistsError("Output already exists")
    protocol, events = exercise(
        port, plan, os.environ.get("SCENAR_FLOCI_SHA256"), dispatch=dispatch
    )
    trail, marker = _public(protocol, events)
    output.mkdir(mode=0o700, parents=True)
    write_json(output / PRIVATE, protocol.model_dump())
    (output / "public").mkdir()
    (output / TRAIL).write_bytes(trail)
    (output / WITHDRAWAL).write_bytes(marker)
    write_json(output / "manifest.json", cloud_manifest(output).model_dump(by_alias=True))


def verify(root: Path) -> None:
    protocol = Protocol.model_validate_json((root / PRIVATE).read_bytes())
    raw = (root / TRAIL).read_bytes()
    events = [Event.model_validate_json(line) for line in raw.splitlines()]
    if _public(protocol, events) != (raw, (root / WITHDRAWAL).read_bytes()):
        raise ValueError("Invalid public AWS evidence or withdrawal marker")
