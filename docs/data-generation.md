# Controlled synthetic datasets

Scenar prepares and generates a frozen matrix of synthetic workflows without
executing detector policies. It exports telemetry for downstream normalization
and keeps truth restricted to evaluation. See the [consumer contract](consumer-contract.md).
EvidenceForge is the separately pinned engine that produces the native records.

## Families and controls

| Family | Authored workflow and checked effects |
| --- | --- |
| `inventory_archive` | Remote session, process lineage, discovery, archive process and actual archive-file creation |
| `remote_access` | RDP session and linked execution on the destination host |
| `persistence` | Scheduled-task and service installation, actor/domain and session identity |
| `credential_access` | Process access to LSASS, requested access mask and exact source process |
| `c2` | Synthetic TLS contacts with periodic, burst, sparse or rotating-destination patterns and native Zeek connection evidence |

These are supported synthetic manifestations, not all ATT&CK techniques. Installing
a service/task does not prove its later execution. A process-access event does not
prove credentials were extracted. TLS contacts do not prove commands were received.
Persistent-connection and DNS-tunnel C2 are not claimed by these recipes.

### Authorization controls

The default matrix uses eight variants per family, size, seed and treatment.
`normal` has only routines and background activity. The single-workflow
`benign`, `malicious` and `ambiguous` cases share the same scenario. Their
private labels say whether maintenance was authorized, unauthorized or unknown.

The four two-workflow cases also share one scenario per seed. `benign_benign`
and `malicious_malicious` give both workflows the same intent. For odd seeds,
`mixed` puts the malicious workflow first and `mixed_reverse` puts it second.
Even seeds swap those orders. Include **all four** in a custom matrix to
balance intent at each position even for a single seed. Count and order alone
cannot identify which workflow was authorized. Three of the four cases contain
at least one malicious workflow, so state the unit of analysis and class
frequencies if scoring whole cases.

Use the controls to test whether a detector infers authorization from
telemetry alone. Score observable behavior against the native effects.
An authorization decision requires separate context, such as the scoped
approvals available to the [investigation pack](reference-tools.md).
Keep matched cases together when splitting data. Count shared captures once
when reporting independent observations.

The [public pair check](../tools/check_paired_export.py) compares the RDP
address, user and last preceding network logon source for that user on FILE-01.
For the balanced LSASS pair a rule restricted to these fields can classify
at most one of the two cases correctly. The optional `--run` argument verifies
case membership against a private dataset and checks that every public file
matches byte for byte between both controls. Supply it when two
cases share a single exported capture. Keep that run directory private.

### Measure observable signals

The [signal example](../examples/dataset-signals.yaml) has two different
remote-access scenarios for each of eight seeds. Each scenario has a private
label and three public observations that can support an imperfect prediction.

| Rule | Evidence on FILE-01 |
| --- | --- |
| Source changed | The type 10 logon address differs from the last type 3 address for that account. |
| Recent logon | The same two events are less than 100 seconds apart. |
| AutoRun disabled | The interactive cmd.exe in the RDP logon session has the `/d` option. |

The authoring schedule sets each indicator in five of eight `signal_malicious`
and three of eight `signal_benign` cases. At least two indicators occur in seven
malicious cases and one benign case. A majority vote should therefore get 14 of
16 right and each single rule 10 of 16 if all observations survive generation.
The example deliberately includes counterexamples. Its scores measure recovery
of a designed pattern. They cannot establish accuracy on unseen attacks or
infer actual permission from a logon.

```sh
uv run --locked scenar dataset prepare examples/dataset-signals.yaml --output runs/signals
uv run --locked scenar dataset run runs/signals --backend /path/to/EvidenceForge
uv run --locked scenar export-public runs/signals --output exports/signals
uv run --locked python tools/check_paired_export.py exports/signals --signals --run runs/signals
```

The scorer verifies the private run and export, makes predictions from public
Security and Sysmon records, then joins the predictions to private cases.
Keep the run and its case mapping away from the consumer. Use both variants
and eight consecutive seeds. Scoring one pair would give a misleading result.

### What changes with the seed

The seed selects a network prefix, operator, origin, previous logon source,
shell switches and action times. It can change the discovery command, archive
paths, scheduled job, service and beacon destination. The two signal cases
share the same nuisance settings. Host roles and the focal destination remain
fixed. The three sizes define topology templates, so a change of subnet alone
provides limited evidence about generalization to other organizations.

Routine cycles add sessions, administration, backups and unusual legitimate
diagnostics. Their explicit authored labels remain private. Unindexed baseline
records remain unknown; they are not automatically labeled benign. Changed
scenarios can change background bytes despite identical seeds.

## Environment and visibility choices

| Size | Hosts | Users |
| --- | ---: | ---: |
| `small` | 3 | 2 |
| `medium` | 10 | 8 |
| `large` | 30 | 28 |

All sizes include `DC-01`, `FILE-01`, `WS-01` and a network sensor. Hosts/users,
segments and references are generated together. Scenar does not prune arbitrary
user scenarios or silently lower workload to fit a timeout. The recipes retain
one hour of warm-up; duration, routine cycles, baseline intensity and stage timeout
are explicit. Source omissions such as the absence of a firewall remain backend
validation warnings, not an assertion that those sources were simulated.

Visibility settings compile into the backend's exact deployed source identities:

```yaml
visibility:
  - mode: complete
  - mode: lossy
    probability: 0.2
    hosts: [FILE-01]
  - mode: delayed
    delay_us: 60000000
    hosts: [FILE-01]
  - mode: missing_endpoint
    hosts: [FILE-01]
```

`complete` preserves the existing collection policy. Loss probability and batching
intervals are applied by Forge. Batching approximates delayed delivery; it is not
a guarantee of a fixed per-record delay or a reconstructed availability timestamp.
`missing_endpoint` disables both Windows Security and Sysmon on explicitly selected
hosts, retaining network collection. Alternatively select exact `source_instances`.
Unknown or conflicting selectors fail instead of silently changing another source.

## Prepare, inspect and generate

```sh
# Eight slots, one family/size/seed. No backend generation during prepare.
uv run --locked scenar dataset prepare examples/dataset-small.yaml --output runs/dataset
uv run --locked scenar dataset inspect runs/dataset
uv run --locked scenar dataset run runs/dataset --backend /path/to/EvidenceForge

# Equivalent Nickel authoring:
uv run --locked scenar dataset prepare examples/dataset-small.ncl --output runs/from-nickel

uv run --locked scenar dataset schema spec
uv run --locked scenar dataset schema visibility
uv run --locked scenar dataset schema expectations
```

[dataset-matrix.yaml](../examples/dataset-matrix.yaml) expands to **768 slots**
across families, variants, sizes, visibility and four C2 patterns. It uses
`visibility_application: derived` so all 192 missing-endpoint cases audit
the original FILE-01 effects before removing its Windows records. Backend
loss experiments that suppress required evidence remain diagnostic.

YAML mapping keys must be unique. Use timezone-aware ISO timestamps for
`start` and `visibility_cutoff`. Dataset settings have microsecond precision.
Scenar rejects finer values that would change the requested instant. Native
record timestamps retain their original precision.

Select a bounded matrix appropriate for available time before generation.

The same API is available in Python:

```python
from pathlib import Path
from scenar.datasets.matrix import DatasetSpec, prepare_dataset, run_dataset
from scenar.datasets.visibility import VisibilitySettings

spec = DatasetSpec(
    families=["remote_access", "persistence"],
    variants=["benign", "malicious"],
    sizes=["small"],
    seeds=[9501],
    visibility=[VisibilitySettings()],
    stage_timeout_seconds=1800,
)
prepare_dataset(spec, Path("runs/native"))
report = run_dataset(Path("runs/native"), backend=Path("/path/to/EvidenceForge"))
```

Preparation freezes scenarios, expectation contracts, backend/catalogue identity,
seeds, configuration and Scenar sources. Source drift prevents execution or qualified
publication. Install the matching implementation to handle that frozen run, or
prepare a new run after an upgrade. Existing directories cannot be reused for retries.
Every planned case remains in the report, including failed generation and missing
native evidence. A malformed stage status does not discard later matrix slots.
`distinct_native_captures` counts unique native digests; distinct bytes alone do not
establish statistical independence. Many cases share recipes and environments.

## Native audits and delivery

Each expected effect is matched to actual Windows Security/Sysmon XML or Zeek
connection/DNS records with file hashes and native record locators. Process/file,
process-access and session relationships use native GUIDs/logon IDs. Authored
identity joins use the backend intent ledger, including reordered output. Beacon
checks anchor recurring ticks to the actual emitted start time. For RDP, the
request must fall within the authored schedule tolerance. Target authentication
(Security 4624 type 10) must follow the emitted request by zero to ten seconds,
or less if the configured tolerance is smaller. This bound separates negotiation
time from schedule jitter. The account, host, IP and session links still have to
match. Missing, ambiguous,
unsupported and observed outcomes remain distinct.

The audit reconciles declared effects; it does not index every ambient or backend
occurrence. A passing command line or backend score cannot
substitute for the required file/network/session evidence. The audit includes no
detector accuracy or policy decision.

Qualified publication requires successful generation, explicit backend acceptance,
and a passing native audit for **every** planned case. Promotion recomputes the
audit and checks frozen input, seed, backend, private intent, annotation and public
telemetry consistency. With backend-applied visibility, cases missing required
evidence remain diagnostic. Derived views instead audit the base capture before
applying the declared degradation, as described below.

```sh
uv run --locked scenar publish runs/dataset ./datasets
uv run --locked scenar publish runs/dataset s3://scenar/datasets

# Includes incomplete/degraded cases; never advances the qualified latest pointer:
uv run --locked scenar publish runs/dataset ./datasets --diagnostic
uv run --locked scenar export-public runs/dataset --output exports/native
```

Native public exports allow only the supported Security/Sysmon XML and Zeek
connection/DNS files under opaque capture paths. Other generated formats such as
eCAR stay in the restricted capture and have no public export adapter.
The full dataset contains private authoring, labels and audits. Public export
validates the native file inventory even for diagnostic datasets; a checksummed
extra labels file is still rejected. See [storage](storage.md) for disk/S3 delivery.

## Verification limits

Recipe/schema and fixture checks do not establish fresh generation success.
Use the [host smoke check](#fresh-native-host-smoke-checks) to exercise the selected
backend, qualification and storage on a provisioned host. Qualification is bounded
by each family's declared effects and supported native formats.

## Resume without losing previous attempts

Stop the original runner before resuming. Resume creates a **new** run; it never
edits the source, overwrites a published identity, or deletes failed attempts:

```sh
uv run --locked scenar dataset resume runs/dataset --output runs/retry \
  --backend /path/to/EvidenceForge
```

The source's frozen inputs, backend identity and Scenar implementation must still
match. A completed, sealed generation is reused only after checksums, successful
stage verdicts, seed, timeout, scenario and private annotations are verified.
Native audits and public exports are recomputed. Failed or unsealed generation is
retried; successful generation with rejected native evidence is reused and remains
rejected if its audit still fails. This avoids regenerating data to fish for a
passing verdict. Change inputs by preparing a new dataset.

`private/history/previous/` retains the entire previous run, including failed or
interrupted attempts. This deliberately costs disk space and allows repeated
resumes to preserve ancestry. The new manifest records its parent's inventory
digest. Frozen runs made with older Scenar source require that matching version;
resume does not bypass source drift enforcement.

Run/resume report case progress on stderr and final JSON on stdout. The JSON
includes `reused`; `attempted` describes cases resolved in this run, including reuse.
Execution remains sequential.

## Qualify a deliberately degraded public view

`visibility_application: backend` is the default and preserves Forge's
collection behavior. Missing required native effects still fail that audit.
For controlled, auditable degradation of an otherwise qualified capture, opt in:

```yaml
families: [inventory_archive]
variants: [benign, malicious]
sizes: [small]
seeds: [9501]
visibility_application: derived
visibility:
  - mode: complete
  - mode: lossy
    probability: 0.2
    hosts: [FILE-01]
  - mode: missing_endpoint
    hosts: [FILE-01]
  - mode: delayed
    delay_us: 60000000
    hosts: [FILE-01]
# Optional as-of cutoff. Only delayed views default to collection end.
# visibility_cutoff: "2024-05-27T12:30:00Z"
```

Derived mode leaves collection overrides out of the generation treatment, requires
backend acceptance and the complete declared-effect native audit, then filters
supported Windows XML and Zeek connection/DNS records. It does not prove complete
coverage of ambient activity or change the underlying scenario's collection policy.
This is a Scenar transformation, separate from Forge's collection-loss simulation.

Without a cutoff, `complete` preserves every supported record and its original
bytes. Loss and missing-endpoint treatments only remove selected records.
Retained XML events keep their native namespace prefixes. Loss uses a
deterministic seed, file and record draw. Missing endpoints remove the Windows
Security and Sysmon records of the selected hosts.

An explicit `visibility_cutoff` requests an as-of view. Delayed views default to
the collection-window end. Availability uses source time plus any modeled delay,
including flow duration for Zeek connections and RTT for DNS responses.
An unknown duration or RTT leaves availability unknown. Only as-of views
withhold these records along with those available after the cutoff.
Version 2 receipts use integer nanoseconds and a nullable cutoff. They describe
modeled availability and preserve source timestamps. Malformed supported
records fail validation. Use the original Scenar version for earlier receipts.

The native capture stays private. `reports/visibility/CASE.json` records every
supported record's identity, source and availability times, inclusion or omission
reason, source hashes, output hashes and treatment. Receipts are restricted because
they describe omitted records. Public view paths use opaque receipt hashes.
Publication/export reconstruct the view and compare the receipt and public bytes.
Qualifying a derived view therefore does not relabel missing records as observed;
it establishes that the declared transformation of audited bytes was performed.
Views and regenerated look-alikes are not independent samples.

## Inspect lineage and validate splits

```sh
uv run --locked scenar dataset lineage runs/dataset > restricted-lineage.json
uv run --locked scenar dataset check-splits restricted-splits.json
```

Lineage verifies the bundle and frozen inputs, then derives capture hashes,
environment hashes excluding collection overrides, related variants, UTC calendar
days covered by the scenario, and parent inventory identity. This report includes
private family/variant metadata and must not accompany a public export.

Split assignments use this contract:

```json
{
  "schema": "scenar/dataset-splits/v1",
  "policy": "within_family",
  "assignments": [
    {"run": "runs/development", "case_id": "case-...", "partition": "development", "exposed": true},
    {"run": "runs/holdout", "case_id": "case-...", "partition": "test", "exposed": false}
  ]
}
```

Supply every case of every referenced run exactly once, using actual IDs from
`dataset lineage`. Exposure must be explicitly declared; Scenar cannot establish
whether a person has already seen a capture. Exposed data cannot be a test holdout.
Omit `policy` or use `disjoint` to reject any shared capture, family,
environment or UTC day across partitions. The example uses `within_family`
to test a family seen during development. It still rejects shared captures,
environments and UTC days, and also rejects reuse of a seed within the same
family. Use different dates, environments and seeds for those holdouts.
Scenar does not automatically partition cases or infer
statistical independence. Split assignments require successful
generation, backend acceptance and native telemetry in a supported public format.
An empty attempt directory cannot establish a capture. Split validation checks
independence separately from publication qualification.

## Preflight and measured runtime history

```sh
uv run --locked scenar dataset preflight runs/dataset \
  --backend /path/to/EvidenceForge --min-free-bytes 10737418240
uv run --locked scenar dataset timings runs/dataset/private/attempts/CASE \
  --history runs/dataset --history runs/previous-dataset
```

Preflight is read-only: selected backend pin, uv availability, the backend's
existing `.venv` interpreter/import, supported spool ancestry checks and writable
output/free space. It reports unknown checks explicitly and returns nonzero unless
all checks pass. It does not install the backend environment, alter permissions or
predict generation success. For EvidenceForge behavior revisions 162, 586, 638 and 697 on
POSIX, existing spool ancestors must be directories owned by root or the
effective user. Group- or world-writable ancestors require the sticky bit.
Other revisions and platforms report unknown spool readiness. Set
`EFORGE_SPOOL_DIR` to choose a spool location.

Each generation writes `reports/measurements.json`: measured stage duration/exit,
native file count and bytes, workload hash, and backend hash. Timing history verifies
bundles and recomputes measurements. Success ranges include only the same scenario
configuration (excluding seed) and backend source. Duplicate bundle identities are
counted once; failures/timeouts and incomparable samples are separate. `--history`
accepts raw generation directories or whole sealed datasets. The reference argument
is a raw generation directory, including a dataset's `private/attempts/CASE`.
No comparable history means no estimate. Host hardware/load are not normalized.

## Fresh native host smoke checks

```sh
uv run --locked scenar dataset smoke --output runs/native-smoke \
  --backend /path/to/EvidenceForge --stage-timeout-seconds 900 \
  --s3-store s3://scenar/native-smoke
```

This runs 16 small cases: all five families with benign/malicious controls plus
lossy, delayed and missing-endpoint inventory/archive views. It requires native
qualification of every case, then checks qualified disk publication/pull and, when
specified, a real S3-compatible roundtrip. Provision the S3 bucket first with
`scenar init-store`. A failed case or roundtrip returns nonzero; reports and partial
runs remain under the new output directory. Backend preflight runs before the matrix.
This is bounded coverage, not all sizes, seeds, C2 patterns or real-world realism.

The weekly/manual [host workflow](../.github/workflows/native-smoke.yml) requires a
trusted Linux self-hosted runner labelled `scenar-native`, Python 3.12+, uv, the
pinned Forge checkout with `uv sync --locked` already completed, and running RustFS.
Configure repository variables `SCENAR_EVIDENCEFORGE`, `SCENAR_SMOKE_S3` and
`RUSTFS_ENDPOINT`, plus secrets `RUSTFS_ACCESS_KEY` and `RUSTFS_SECRET_KEY`. Use a
store dedicated to this synthetic test data. The workflow runs no pull-request code,
serializes scheduled executions, and uploads only summary/preflight reports; full
bundles and truth remain in the restricted runner/store. Host provisioning and
enabling the workflow in a remote repository are separate from adding its file.
Set repository variable `SCENAR_NATIVE_SMOKE_ENABLED=true` after provisioning;
the job remains disabled until this explicit opt-in is configured.
