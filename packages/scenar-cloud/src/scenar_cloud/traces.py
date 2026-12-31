"""Seal synthetic traces with a private case index and reproducible public bytes."""

import hashlib
from pathlib import Path
from typing import Literal

from scenar.io import files, write_json

from .bundle import PRIVATE, Record, cloud_manifest

Kind = Literal["entra", "agent-itdr"]


class TraceCase(Record):
    file: str
    context: list[dict[str, str]]


class TraceIndex(Record):
    schema_id: Literal["scenar/cloud/traces/v1"] = "scenar/cloud/traces/v1"
    kind: Kind
    seed: int
    cases: dict[str, TraceCase]


class Traces:
    def __init__(self) -> None:
        self.cases: dict[str, TraceCase] = {}
        self.public: dict[str, bytes] = {}

    def add(self, key: str, rows: list[str], context: list[dict[str, str]]) -> None:
        if key in self.cases:
            raise ValueError(f"Duplicate trace case {key}")
        payload = ("\n".join(rows) + "\n").encode()
        name = hashlib.sha256(payload).hexdigest() + ".jsonl"
        self.public[name] = payload
        self.cases[key] = TraceCase(file=name, context=context)


def _render(kind: Kind, seed: int) -> tuple[TraceIndex, dict[str, bytes]]:
    if kind == "entra":
        from .entra import render
    else:
        from .agent_itdr import render
    traces = Traces()
    render(seed, traces)
    return TraceIndex(kind=kind, seed=seed, cases=traces.cases), traces.public


def write_traces(output: Path, kind: Kind, seed: int) -> None:
    index, public = _render(kind, seed)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_json(output / PRIVATE, index.model_dump(mode="json"))
    (output / "public").mkdir()
    for name, payload in public.items():
        (output / "public" / name).write_bytes(payload)
    write_json(
        output / "manifest.json", cloud_manifest(output).model_dump(mode="json", by_alias=True)
    )


def verify(root: Path) -> None:
    index = TraceIndex.model_validate_json((root / PRIVATE).read_bytes())
    expected, public = _render(index.kind, index.seed)
    artifacts = {
        f"public/{name}": hashlib.sha256(data).hexdigest() for name, data in public.items()
    }
    actual = files(root)
    if index != expected or set(actual) != {"manifest.json", PRIVATE, *artifacts}:
        raise ValueError("Invalid cloud trace inventory")
    if any(actual[name] != digest for name, digest in artifacts.items()):
        raise ValueError("Cloud observations differ from the recorded experiment")
