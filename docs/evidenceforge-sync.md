# EvidenceForge setup and identity

Scenar uses an external EvidenceForge checkout. Set its location with
`SCENAR_EVIDENCEFORGE` or a command's `--backend` option. Scenar does not install or
patch the backend.

Follow the [quick start](../README.md#quick-start) to install the public default.
For the older Studio release, use the [submodule guide](../vendor/README.md).

EvidenceForge validates scenarios, generates telemetry and produces backend quality
reports. Scenar invokes these stages through `uv run --locked --project CHECKOUT
eforge`, then checks the acceptance verdict and audits emitted records against the
dataset's declared effects. Scenar owns the dataset matrix, frozen inputs, retries,
visibility transformations, ground truth, lineage and storage. Both the generator's
acceptance and the native audit must pass for dataset qualification.

## Active pin

The [reviewable pin](../toolchains/evidenceforge.json) and
[installed pin](../src/scenar/resources/evidenceforge.json) select
[EvidenceForge 3.2.0 at 51a4bef](https://github.com/Cisco-Talos/EvidenceForge/commit/51a4bef15f9016999a1f38ebd429976e7b7e9686),
behavior revision 697. Scenar checks the full Git commit, source digest,
package version, behavior revision and lockfile digest. Keep the Git metadata.
An exported source tree has no commit identity. Old frozen plans still require
their recorded engine, including the earlier unverified 2.1.2 snapshot.

Run `uv sync --locked --project "$SCENAR_EVIDENCEFORGE"` with
`UV_PROJECT_ENVIRONMENT` unset to create the backend's own `.venv`.
Scenar clears this override in backend subprocesses so uv cannot synchronize
the generator into Scenar's selected environment.

The vendored 3.0.0 release has behavior revision 638. Use
`--pin toolchains/evidenceforge-vendored.json` during preparation to select it.
The [historical qualification](../vendor/qualification.json) covers the earlier
investigation recipe. Prepare new inputs to use the current workflow shell.

`inspect_backend` hashes `src/evidenceforge`, the command implementation,
`pyproject.toml`, `uv.lock` and any `examples/` tree included by the backend
wheel. It excludes Python bytecode. Preparation freezes the
selected identity, and generation checks it. Prepare/validate/generate commands
enforce the packaged active pin; `--pin` selects an explicit alternative.

```sh
scenar backend inspect --backend /path/to/EvidenceForge
scenar backend check --backend /path/to/EvidenceForge --pin toolchains/evidenceforge.json
```

The backend needs its own locked environment and filesystem permissions. For a
prepared dataset, check readiness without generating telemetry:

```sh
scenar dataset preflight runs/dataset --backend /path/to/EvidenceForge
```

See [preflight and runtime measurements](data-generation.md#preflight-and-measured-runtime-history)
for the supported checks. Successful preflight establishes prerequisites, not
generation success.

## Studio network visualizer in v3.0.0

EvidenceForge Studio can display the network defined by a scenario or an
organization pack. The upstream release is commit
`f91a368d63f980f6d4e71e49f692ea2392b2cf77`. Download the Studio installer for
your platform and verify it against the companion SHA-256 file. [Upstream release and installers](https://github.com/Cisco-Talos/EvidenceForge/releases/tag/v3.0.0)

Build the branch-office example in a fresh directory. Studio's file picker
accepts YAML. The authored JSON is valid YAML, so a private copy with a
`.yaml` extension preserves the exact scenario Scenar wrote.

```sh
uv run --locked scenar build examples/attack-mixed.yaml --output runs/branch-network
cp runs/branch-network/private/scenario.json runs/branch-network/private/branch-office.yaml
```

1. In **Scenarios → New scenario**, open the arrow beside **Create scenario** and select **Import scenario**. Choose `private/branch-office.yaml`, give the scenario a name, select **Import scenario** to review it, then **Confirm import**.
2. Open **Visualize**. The map should show the `workstations`, `servers` and `dmz` segments. Search for `FW-BO-EDGE` and select the firewall. Its static NAT rule maps the DMZ web server `WEB-BO-01` from `10.44.30.10` to `45.83.220.5`.
3. Use **More export options → Save image as PNG…** in the diagram toolbar. Open the image and check that it includes the selected device at the current zoom. The same menu offers **Copy image to clipboard**. [Tagged Studio guide](https://github.com/Cisco-Talos/EvidenceForge/blob/f91a368d63f980f6d4e71e49f692ea2392b2cf77/docs/studio.md#import-scenarios-packs-and-bundles)

The manually dispatched workflow checks the exact release checkout against
`toolchains/evidenceforge-vendored.json` and validates the branch-office
scenario. It exercises Studio's import and environment APIs with that scenario
and checks the diagram data for its segments, web server and firewall rule.
It also runs the tagged topology, diagram renderer, coverage and search tests
from the upstream Python and npm lockfiles, using Node.js 24.22.1 for the
renderer. The dataset steps check preflight, generate and audit both LSASS
cases, verify the bundle and run the public export. [Release workflow](../.github/workflows/evidenceforge-vendored.yml)

## Check the investigation workflows

The original `cmd.exe /k` parent received a finite lifetime from the 3.2.0
storyline scheduler. Its pending close conflicted with RDP teardown and
generation exited 21. The [investigation pack](../packs/investigation-episodes/README.md)
now models a persistent inventory batch job. Its shell remains available to
the discovery and archive processes until session teardown. Scenar renders
the command as telemetry and never invokes the batch file.

Run all six investigation families against the active pin in a fresh directory.
Omitting `--family` includes both seeds for each family.

```sh
uv run --locked scenar prepare investigation-episodes --output runs/investigation-check \
  --stage-timeout-seconds 1800
uv run --locked scenar run runs/investigation-check
uv run --locked scenar verify runs/investigation-check
uv run --locked scenar grade-investigation runs/investigation-check > runs/scores.json
```

Check `reports/summary.json` for `execution_complete`. This requires backend
acceptance and native qualification of all 12 captures, plus all 576 reference
comparisons. The [core workflow](../.github/workflows/ci.yml) also checks for
eight distinct public feeds and verifies that the
[48 score rows](reference-tools.md#grade-investigation-decisions) include every
adjudicated action. The separate backend compatibility check below
retains its four-case sample.

An RDP connection can take several seconds to reach authentication. For
EvidenceForge truth schema 5, Scenar matches the session intent and storyline
to a single successful type-10 logon in `GROUND_TRUTH_EVENTS.jsonl`. It
checks the account, target, source address and logon ID against Windows event
4624. The five-second clock tolerance starts at authentication. Older captures
without this ledger retain the original comparison to the authored start.

## Compare backends

```sh
mkdir -p checks
scenar backend compare /path/to/candidate --backend /path/to/active
scenar backend compare /path/to/candidate --backend /path/to/active \
  --matrix-output checks/candidate-01
scenar backend schema --backend /path/to/candidate > checks/candidate-schema.json
```

To compare the same families and seeds against the vendored backend, prepare
them with the release pin. `scenar run` writes a report even when generation fails.

```sh
export SCENAR_EVIDENCEFORGE="$PWD/vendor/evidenceforge"
uv run --locked scenar prepare investigation-episodes --output checks/v3-investigation \
  --pin toolchains/evidenceforge-vendored.json \
  --family benign_only --family independent_shared_parent
uv run --locked scenar run checks/v3-investigation
```

The compatibility matrix runs two seeds each of `benign_only` and
`independent_shared_parent` on both backends. Its verdict covers complete
qualification of those cases. Schema differences and failed slots are retained;
the verdict does not establish compatibility for every recipe or platform.
The matrix output directory must be new.

When changing the active backend, review its source/configuration differences,
run the relevant generation and regression checks, and update the packaged and
reviewable pins together. Existing frozen runs require their recorded identities.
Changing the backend produces a new capture, not a replay. No automatic backend
synchronization or pin update runs in the background.

## Nickel contracts

`generated/ef_events.ncl` supplies the 3.2.0 authoring contracts.
`generated/ef_events_v3.ncl` exposes the 3.0.0 `EventSpec` contract
and event type list for Nickel authors targeting 3.0.0. Nickel checks
supported scalar/event shapes. Nullable unions, nested references and unsupported
schema forms use `Dyn`; backend validation remains authoritative. These contracts
are not a complete EvidenceForge validator.

To generate contracts from a selected checkout:

```sh
uv run --locked --project /path/to/EvidenceForge python \
  /path/to/scenar/tools/gen_ef_contracts.py > checks/ef_events.ncl
```

The generator records a canonical scenario-schema digest in its output. Review
contract changes and run `bash tests/run.sh` with Nickel installed before replacing
`generated/ef_events.ncl`.
