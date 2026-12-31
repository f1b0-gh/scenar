"""Loopback-only AWS SDK calls and bounded CloudTrail delivery for Floci."""

import gzip
import http.client
import io
import json
import os
import time
import zlib
from contextlib import ExitStack, closing
from typing import Literal

from botocore.client import BaseClient
from botocore.config import Config
from botocore.configprovider import ConstantProvider
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import Session
from pydantic import Field

from .aws import ACCOUNT, POLICY, REGION, ROOT, SESSION, Dispatch, Event, Plan, Projection, Protocol

_LIMIT = 1024 * 1024
_PREFIX = f"AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/"


class Health(Projection):
    status: Literal["UP"]
    cloud: Literal["aws"]
    version: Literal["2.7.0"]
    services: dict[str, str]


def _health(port: int) -> Health:
    if not 1 <= port <= 65535:
        raise ValueError("Invalid Floci port")
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
        try:
            connection.request("GET", "/_floci/health")
            response = connection.getresponse()
            raw = response.read(_LIMIT + 1)
            if response.status != 200 or len(raw) > _LIMIT:
                raise ValueError
            health = Health.model_validate_json(raw)
            if any(health.services.get(name) != "running" for name in ("s3", "iam", "cloudtrail")):
                raise ValueError
            return health
        except (ValueError, http.client.HTTPException, OSError):
            raise RuntimeError("Expected a healthy Floci 2.7.0 AWS server on loopback") from None


class SessionKeys(Projection):
    AccessKeyId: str = Field(min_length=1, repr=False)
    SecretAccessKey: str = Field(min_length=1, repr=False)
    SessionToken: str = Field(min_length=1, repr=False)


def _client(
    session: Session, service: str, port: int, credentials: dict | Literal["bootstrap"]
) -> BaseClient:
    keys = None if credentials == "bootstrap" else SessionKeys.model_validate(credentials)
    endpoint = f"http://127.0.0.1:{port}"

    def require_loopback(request, **kwargs) -> None:
        if not request.url.startswith(endpoint + "/"):
            raise RuntimeError("Refused AWS request outside the Floci endpoint")

    client = session.create_client(
        service,
        endpoint_url=endpoint,
        region_name=REGION,
        aws_access_key_id=keys.AccessKeyId if keys else "test",
        aws_secret_access_key=keys.SecretAccessKey if keys else "test",
        aws_session_token=keys.SessionToken if keys else None,
        config=Config(
            signature_version="s3v4" if service == "s3" else "v4",
            proxies={},
            connect_timeout=3,
            read_timeout=4,
            retries={"total_max_attempts": 1},
            s3={"addressing_style": "path"},
            ignore_configured_endpoint_urls=True,
        ),
    )
    client.meta.events.register("before-send", require_loopback)
    return client


def _require_empty(iam: BaseClient, s3: BaseClient, trail: BaseClient) -> None:
    roles = iam.list_roles()
    buckets = s3.list_buckets()
    if (
        roles["Roles"]
        or roles["IsTruncated"] is not False
        or buckets["Buckets"]
        or buckets.get("ContinuationToken")
        or trail.describe_trails()["trailList"]
    ):
        raise ValueError("Use a fresh Floci instance with no roles, buckets or trails")


def _keys(s3: BaseClient, bucket: str) -> list[str]:
    listing = s3.list_objects_v2(Bucket=bucket, MaxKeys=32)
    keys = [item["Key"] for item in listing.get("Contents", [])]
    if listing["IsTruncated"] is not False or listing["KeyCount"] != len(keys) or len(keys) > 32:
        raise ValueError("Partial or oversized Floci object inventory")
    return sorted(keys)


def _drop_bucket(s3: BaseClient, bucket: str) -> None:
    for key in _keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _get(s3: BaseClient, bucket: str, key: str) -> bytes:
    with closing(s3.get_object(Bucket=bucket, Key=key)["Body"]) as body:
        raw = body.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("Oversized Floci object")
    return raw


class LogFile(Projection):
    Records: list[dict] = Field(min_length=1, max_length=7)


def decode_log(raw: bytes) -> list[dict]:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            data = stream.read(_LIMIT + 1)
        if len(data) > _LIMIT:
            raise ValueError
        return LogFile.model_validate_json(data).Records
    except (ValueError, OSError, EOFError, zlib.error):
        raise ValueError("Invalid or oversized CloudTrail log") from None


def read_trail(s3: BaseClient, bucket: str, timeout: float = 10) -> list[dict]:
    """Collect a stopped trail. No LookupEvents fallback for missing data events."""
    deadline = time.monotonic() + timeout
    seen: set[str] = set()
    records = []
    while True:
        for key in _keys(s3, bucket):
            if key in seen:
                continue
            if not key.startswith(_PREFIX) or not key.endswith(".json.gz"):
                raise ValueError("Unexpected object in Floci CloudTrail destination")
            records.extend(decode_log(_get(s3, bucket, key)))
            seen.add(key)
        if len(records) >= 7:
            return records
        if time.monotonic() >= deadline:
            raise RuntimeError("Incomplete CloudTrail delivery from Floci")
        time.sleep(0.2)


def _start(stack: ExitStack, trail: BaseClient, name: str, bucket: str, logs: str) -> None:
    trail.create_trail(Name=name, S3BucketName=logs, IncludeGlobalServiceEvents=True)
    stack.callback(trail.delete_trail, Name=name)
    selectors = [
        {
            "IncludeManagementEvents": True,
            "ReadWriteType": "All",
            "DataResources": [
                {"Type": "AWS::S3::Object", "Values": [f"arn:aws:s3:::{bucket}/selected/"]}
            ],
        }
    ]
    trail.put_event_selectors(TrailName=name, EventSelectors=selectors)
    if trail.get_event_selectors(TrailName=name)["EventSelectors"] != selectors:
        raise ValueError("Floci did not retain the requested CloudTrail selectors")
    trail.start_logging(Name=name)


def _write(client: BaseClient, bucket: str, key: str, *, deny: bool = False) -> str:
    try:
        response = client.put_object(Bucket=bucket, Key=key, Body=key.encode())
    except ClientError as error:
        response = error.response
        if (
            not deny
            or response["Error"]["Code"] != "AccessDenied"
            or response["ResponseMetadata"]["HTTPStatusCode"] != 403
        ):
            raise
    else:
        if deny or response["ResponseMetadata"]["HTTPStatusCode"] != 200:
            raise RuntimeError("Unexpected S3 write result. Check Floci IAM enforcement")
    return response["ResponseMetadata"]["RequestId"]


def _run(
    stack: ExitStack,
    session: Session,
    port: int,
    plan: Plan,
    health: Health,
    digest: str | None,
    dispatch: Dispatch | None,
) -> tuple[Protocol, list[Event]]:
    iam, sts, s3, trail = [
        stack.enter_context(closing(_client(session, name, port, "bootstrap")))
        for name in ("iam", "sts", "s3", "cloudtrail")
    ]
    if sts.get_caller_identity()["Arn"] != ROOT:
        raise ValueError("Unexpected Floci account")
    _require_empty(iam, s3, trail)
    stack.callback(_require_empty, iam, s3, trail)
    logs = "scenar-" + plan.name("logs")
    name = "scenar-" + plan.name("trail")
    for bucket in (logs, plan.bucket):
        s3.create_bucket(Bucket=bucket)
        stack.callback(_drop_bucket, s3, bucket)
    _start(stack, trail, name, plan.bucket, logs)
    trust = {"Effect": "Allow", "Principal": {"AWS": ROOT}, "Action": "sts:AssumeRole"}
    role = iam.create_role(
        RoleName=plan.role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
    )
    stack.callback(iam.delete_role, RoleName=plan.role)
    ids = [role["ResponseMetadata"]["RequestId"]]

    def set_policy(effect: Literal["Allow", "Deny"]) -> None:
        response = iam.put_role_policy(
            RoleName=plan.role, PolicyName=POLICY, PolicyDocument=plan.policy(effect)
        )
        ids.append(response["ResponseMetadata"]["RequestId"])

    set_policy("Allow")
    stack.callback(iam.delete_role_policy, RoleName=plan.role, PolicyName=POLICY)
    assumed = sts.assume_role(RoleArn=plan.role_arn, RoleSessionName=SESSION, DurationSeconds=900)
    ids.append(assumed["ResponseMetadata"]["RequestId"])
    if assumed["AssumedRoleUser"]["Arn"] != plan.session_arn:
        raise ValueError("Unexpected Floci role session")
    credentials = assumed["Credentials"]
    writer = stack.enter_context(closing(_client(session, "s3", port, credentials)))
    before, after, denied = plan.keys
    _write(writer, plan.bucket, plan.control)
    attempted = False
    acknowledged = None

    def write_once() -> str:
        nonlocal attempted, acknowledged
        if attempted:
            raise RuntimeError("Write already dispatched")
        attempted = True
        acknowledged = _write(writer, plan.bucket, before)
        return acknowledged

    response = dispatch(write_once) if dispatch else write_once()
    if not acknowledged or response != acknowledged:
        raise RuntimeError("Host dispatch acknowledgement missing or mismatched")
    ids.append(acknowledged)
    # Scenar anchors its withdrawal marker to this acknowledgement. IAM stays unchanged.
    ids.append(_write(writer, plan.bucket, after))
    set_policy("Deny")
    ids.append(_write(writer, plan.bucket, denied, deny=True))
    trail.stop_logging(Name=name)
    if trail.get_trail_status(Name=name)["IsLogging"] is not False:
        raise ValueError("Floci trail did not stop")

    keys = _keys(s3, plan.bucket)
    if keys != sorted([before, after, plan.control]) or any(
        _get(s3, plan.bucket, key) != key.encode() for key in keys
    ):
        raise ValueError("Floci S3 readback disagrees with write results")
    events = []
    for record in read_trail(s3, logs):
        event = Event.model_validate(record)
        if (
            event.eventCategory == "Data"
            and record["userIdentity"]["accessKeyId"] != credentials["AccessKeyId"]
        ):
            raise ValueError("Unexpected Floci writer identity")
        events.append(event)
    return Protocol(
        seed=plan.seed,
        floci_sha256=digest,
        floci_version=health.version,
        api_request_ids=ids,
        stored_keys=keys,
    ), events


def exercise(
    port: int, plan: Plan, digest: str | None, *, dispatch: Dispatch | None = None
) -> tuple[Protocol, list[Event]]:
    health = _health(port)
    session = Session()
    for name in ("config_file", "credentials_file"):
        session.set_config_variable(name, os.devnull)
    for name in ("profile", "data_path"):
        session.get_component("config_store").set_config_provider(name, ConstantProvider(None))
    try:
        with ExitStack() as stack:
            return _run(stack, session, port, plan, health, digest, dispatch)
    except (BotoCoreError, ClientError, KeyError, TypeError) as error:
        # SDK errors and unexpected response bodies may contain credentials.
        raise RuntimeError(f"Local Floci experiment failed ({type(error).__name__})") from None
