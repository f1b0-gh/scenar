"""Shared sealing and strict public inventory checks for local cloud experiments."""

import hashlib
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from scenar.bundle import Artifact, BundleManifest
from scenar.io import canonical, files

PRIVATE = "private/cloud.json"
SCW = "public/iam.jsonl"
TRAIL = "public/cloudtrail.jsonl"
WITHDRAWAL = "public/withdrawal.json"


class Record(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


def cloud_manifest(root: Path) -> BundleManifest:
    artifacts = [
        Artifact(path=path, sha256=sha, size=(root / path).stat().st_size)
        for path, sha in files(root).items()
        if path != "manifest.json"
    ]
    identity = hashlib.sha256(canonical([a.model_dump() for a in artifacts])).hexdigest()
    return BundleManifest(
        bundle_id="cloud-" + identity,
        maturity="experimental",
        provenance="transformed",
        files=artifacts,
    )


def verify_cloud(root: Path, manifest: BundleManifest) -> None:
    paths = {a.path for a in manifest.files}
    if manifest != cloud_manifest(root):
        raise ValueError("Invalid cloud bundle identity")
    if paths == {SCW, PRIVATE}:
        from .scaleway import verify
    elif paths == {TRAIL, WITHDRAWAL, PRIVATE}:
        from .aws import verify
    elif PRIVATE in paths and all(name == PRIVATE or name.endswith(".jsonl") for name in paths):
        from .traces import verify
    else:
        raise ValueError("Invalid cloud bundle inventory")
    verify(root)
