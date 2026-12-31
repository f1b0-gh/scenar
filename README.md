# Scenar

Scenar turns scenarios into reproducible synthetic security datasets. It runs
EvidenceForge, audits the events and exports observations separately from
private ground truth. These instructions describe the [source distribution on main](https://github.com/f1b0-gh/scenar/tree/main).

[Architecture](ARCHITECTURE.md)

- **Controlled datasets:** reusable families, benign/malicious controls, routine
  activity, environment sizes and configurable telemetry visibility.
- **Auditable output:** native record checks, explicit unknowns, private truth,
  reproducible visibility receipts and dataset lineage.
- **Reliable runs:** frozen inputs, resumable execution, retained failures,
  preflight checks and measured runtime history.
- **Verified delivery:** checksummed disk/S3 bundles and explicit public exports.

The experimental [cloud commands](docs/cloud-emulation.md) run without cloud
accounts or EvidenceForge. `cloud aws-sts` uses Floci to test a temporary role
against S3 and read its CloudTrail events. `cloud scaleway-iam` uses Mockway
to check key inventories. Both include a simulated grant withdrawal.
Use [`cloud agent-itdr`](docs/cloud-emulation.md#azure-blob-and-entra) to
investigate two agents that share a blueprint, a withdrawn grant and a late
risk detection. The synthetic Entra cases run without a cloud account.

## Relationship to EvidenceForge

[EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge) is the external engine
that generates synthetic telemetry. Scenar invokes its `eforge` CLI in a separately
managed environment and records the exact backend identity used for each run.

| Component | Responsibility |
| --- | --- |
| EvidenceForge | Scenario validation, telemetry generation and backend quality reports |
| Scenar | Scenario authoring, dataset matrices, seeds, execution/resume, native evidence audits, ground truth, visibility, provenance and exports |

Dataset qualification requires both EvidenceForge's acceptance verdict and
Scenar's audit of the emitted evidence. Scenar pins the official EvidenceForge
v3.0.0 release, with Studio's network visualizer, as a Git submodule.
EvidenceForge runs in its own environment. See the [vendor guide](vendor/README.md)
for the release identity and the [backend setup](docs/evidenceforge-sync.md)
for Scenar's generation pin.

The integration boundary is **Scenar → normalization pipeline → Detect**.
Scenar exports telemetry in its generated formats. Normalization and detector
runtime are outside this repository; neither is required to generate or export data.

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). Nickel and Docker
are optional. From a source checkout:

```sh
uv sync --locked
uv run --locked scenar --help

# Prepare and inspect a small matrix without generating telemetry.
uv run --locked scenar dataset prepare examples/dataset-small.yaml --output runs/small
uv run --locked scenar dataset inspect runs/small

# Select a compatible EvidenceForge checkout, then check and run it.
export SCENAR_EVIDENCEFORGE=/path/to/EvidenceForge
uv run --locked scenar dataset preflight runs/small
uv run --locked scenar dataset run runs/small

# Export observations only, after checking the generated dataset.
uv run --locked scenar export-public runs/small --output exports/small
```

The default generation pin selects EvidenceForge 2.1.2, behavior revision 162.
To run the paired LSASS dataset with the vendored 3.0.0 release instead, use a
new output directory and select the release pin during preparation.

```sh
git submodule update --init vendor/evidenceforge
export SCENAR_EVIDENCEFORGE="$PWD/vendor/evidenceforge"
uv sync --locked --project "$SCENAR_EVIDENCEFORGE"
uv run --locked scenar dataset prepare examples/dataset-lsass.yaml --output runs/lsass-v3 \
  --pin toolchains/evidenceforge-vendored.json
uv run --locked scenar dataset run runs/lsass-v3
```

The investigation pack can stop during RDP teardown on 3.0.0. [Backend qualification](docs/evidenceforge-sync.md#active-pin)

After stopping an interrupted run, reuse verified captures in a new run:

```sh
uv run --locked scenar dataset resume runs/small --output runs/retry
```

Output directories must be new. Failed or unqualified attempts remain inspectable;
only fully qualified datasets can advance the normal publication pointer.
The full bundle contains private truth: distribute only an explicit public export
to consumers that must not see labels or authoring state.

## Documentation

- [EvidenceForge Studio network visualizer](docs/evidenceforge-sync.md#studio-network-visualizer-in-v300)
- [Dataset generation, visibility, resume, lineage and diagnostics](docs/data-generation.md)
- [ATT&CK mapping, ground truth and background activity](docs/attack-ground-truth.md)
- [Disk/S3 storage and local RustFS](docs/storage.md)
- [Consumer data contract](docs/consumer-contract.md)
- [Reference and compatibility commands](docs/reference-tools.md)
- [Contributing and verification](CONTRIBUTING.md)
- [Release procedure](docs/releasing.md)
- [Documentation index](docs/README.md)

## Attribution and scope

Scenar-owned code is licensed under the [Apache License 2.0](LICENSE).
Third-party components retain their own notices and terms.

See [acknowledgements and component provenance](ACKNOWLEDGEMENTS.md) for
EvidenceForge and MITRE ATT&CK attribution.

The project is experimental. Fresh generation requires a compatible backend and a
provisioned host. See the [release procedure](docs/releasing.md) for verification scope.
