# Scenar

An authorized inventory job and an intrusion can both create the same archive.
Scenar generates synthetic security logs, checks that the expected events appeared
and separates the observations from private authorization labels.

- **Controlled datasets:** reusable families, benign/malicious controls, routine
  activity, environment sizes and configurable telemetry visibility.
- **Auditable output:** native record checks, explicit unknowns, private truth,
  reproducible visibility receipts and dataset lineage.
- **Reliable runs:** frozen inputs, resumable execution, retained failures,
  preflight checks and measured runtime history.
- **Verified delivery:** checksummed disk/S3 bundles and explicit public exports.

The optional [scenar-cloud package](docs/cloud-emulation.md) runs without cloud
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

A dataset qualifies when EvidenceForge accepts the output and Scenar verifies
the expected events in the native records. The default engine is the
[public 3.2.0 commit](docs/evidenceforge-sync.md#active-pin). The
[3.0.0 submodule](vendor/README.md) remains available for compatibility checks.
See [how a capture reaches the public export](ARCHITECTURE.md).

The integration boundary is **Scenar → normalization pipeline → Detect**.
Scenar exports telemetry in its generated formats. Normalization and detector
runtime are outside this repository; neither is required to generate or export data.

## Quick start

With Python 3.12+ and uv, prepare two synthetic process-access cases from the
Scenar repository root. Preparation only writes a private plan. Choose fresh paths
and keep the run directory private because it contains the answer key.

```sh
uv sync --locked
uv run --locked scenar dataset prepare examples/dataset-lsass.yaml --output runs/lsass
uv run --locked scenar dataset inspect runs/lsass
```

Look for `"planned": 2` and the variants `benign` and `malicious`. To generate
logs on Linux, clone the pinned backend into a new sibling directory and install
its locked dependencies. The two cases can take several minutes.

```sh
git clone https://github.com/Cisco-Talos/EvidenceForge.git ../scenar-eforge
export SCENAR_EVIDENCEFORGE="$(cd ../scenar-eforge && pwd)"
git -C "$SCENAR_EVIDENCEFORGE" checkout --detach 51a4bef15f9016999a1f38ebd429976e7b7e9686
uv sync --locked --project "$SCENAR_EVIDENCEFORGE"
uv run --locked scenar dataset preflight runs/lsass
uv run --locked scenar dataset run runs/lsass
uv run --locked scenar verify runs/lsass
uv run --locked scenar export-public runs/lsass --output exports/lsass
uv run --locked python tools/check_paired_export.py exports/lsass --run runs/lsass
```

Check for two qualified cases before sharing only `exports/lsass`. Both cases
use the same authored activity with different private authorization labels.
The check compares each remote user's earlier network logon and RDP source,
then verifies that all public telemetry matches byte for byte. Captures with
the same native digest share one public directory. These controls test what a
detector can infer about authorization from the same activity.

To measure which actions an investigator escalates, clears or leaves unresolved,
[generate the investigation pack](docs/evidenceforge-sync.md#check-the-investigation-workflows)
and [grade decisions](docs/reference-tools.md#grade-investigation-decisions).
The pack varies which approvals arrive by the decision deadline.

Use the [16 signal cases](docs/data-generation.md#measure-observable-signals)
to compare single indicators with a majority vote on public telemetry.
Use the [eight inventory cases](docs/data-generation.md#prepare-inspect-and-generate)
to explore routine activity, mixed intent and ambiguous authorization.
[Resume an interrupted run](docs/data-generation.md#resume-without-losing-previous-attempts)
in a fresh directory. Failed attempts remain inspectable.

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
