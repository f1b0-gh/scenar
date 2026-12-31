# Consumer data contract

Scenar exports generated telemetry for downstream normalization and analysis.
The integration boundary is **Scenar → normalization pipeline → Detect**.
Normalization, detector inference, investigation and dossier construction are
outside Scenar. This repository supplies no normalization pipeline or Detect
runtime and does not require either to generate or export datasets.

## Export observations

Verify a completed bundle and export its approved observations:

```sh
scenar verify runs/dataset
scenar export-public runs/dataset --output exports/normalization-input
```

The destination must be new. `export-public` verifies the source bundle and copies
only approved `public/` files, removing that prefix. Dataset exports are checked
against the capture inventory or reconstructed derived view before copying.

| Source workflow | Public export |
| --- | --- |
| [Synthetic Entra and two-agent experiments](cloud-emulation.md#azure-blob-and-entra) | One digest-named JSONL file per distinct observation stream. Case names and policy context stay private. |
| [AWS STS experiment](cloud-emulation.md#aws-sts-with-floci) | `cloudtrail.jsonl` with selected fields from seven emulator events in API order and a separate simulated `withdrawal.json` marker |
| [Scaleway IAM experiment](cloud-emulation.md#scaleway-iam-with-mockway) | `iam.jsonl` with paired Mockway key inventories and explicitly simulated grant withdrawal |
| `scenar dataset` | Windows Security/Sysmon XML and Zeek connection/DNS files, grouped by capture digest or derived-view ID |
| Investigation reference pack | Candidate feeds and public JSON views used by the [reference harness](reference-tools.md#reference-evaluation) |

These formats are distinct. Dataset exports retain source telemetry formats;
Scenar does not convert them to a Detect-specific schema. Generated formats outside
the export allowlist, including eCAR, stay in the restricted capture.

Complete derived views retain supported XML and Zeek bytes, including incomplete
connections and DNS rows with unknown RTT. As-of views exclude records whose
availability cannot be established. Derived views preserve source timestamps. Their visibility transformations and
availability assumptions are described in [dataset generation](data-generation.md#qualify-a-deliberately-degraded-public-view).
Missing records do not establish benign activity or the absence of an event.

## Genuine Windows EVTX export

Use a separately pinned EvidenceForge checkout with the `export-evtx` command:

```sh
scenar backend inspect --backend /path/to/evidenceforge > encoder-pin.json
scenar export-public runs/dataset --output exports/evtx \
  --windows-format evtx --backend /path/to/evidenceforge \
  --pin encoder-pin.json --receipt restricted/evtx-export.json
```

Review and retain the candidate encoder pin before use. This does not promote the
active generation backend or change its frozen identity. Scenar verifies the bundle
and its public allowlist, then invokes external
`uv run --locked --project BACKEND eforge export-evtx SOURCE.xml OUTPUT.evtx`.
Only `windows_event_security.xml` and `windows_event_sysmon.xml` become genuine
`.evtx` files; Zeek `conn.json` and `dns.json` bytes and relative paths stay unchanged.
The default export still retains XML. Scenar does not embed an EVTX writer.

The destination and receipt must be new. The receipt must be outside both the public
export and the source bundle. It records the source manifest hash, separate encoder
identity, and source/output paths, SHA-256 hashes and sizes. Keep this receipt with
the trusted controller: it is not detector input. The frozen bundle is unchanged.
A failed conversion or timeout removes staging data and leaves no completed export
or receipt. `--timeout` bounds each encoder invocation (default 300 seconds),
including its child processes. EVTX export currently requires a POSIX host.

The encoder rejects unsupported XML instead of inventing native fields. Each input
must contain one host and channel with increasing native record IDs; reset epochs
must be split upstream. Export success establishes encoding, not new generation
qualification or acceptance. Downstream binary decoding is a separate step:
**Scenar → EvidenceForge EVTX → debinarizr JSON → Normalizr**. Normalizr receives
JSON; neither binary decoding nor normalization runs inside Scenar.

## Restricted provenance and truth

The full bundle is for the trusted experiment controller and evaluator. It
contains material that must not be exposed as detector input:

| Artifact | Purpose |
| --- | --- |
| `manifest.json` | Versioned inventory with file paths, sizes, SHA-256 hashes and capture/view identity |
| Frozen scenarios, backend identity and source configuration | Reproduction and integrity checks |
| Private ground truth and audit reports | Scoped labels and evidence qualification |
| `reports/visibility/CASE.json` in derived mode | Source/output hashes, record inclusion decisions and modeled availability |
| `scenar dataset lineage RUN` output | Capture ancestry, family/environment identity and split validation |

`export-public` does not copy the full manifest, private truth, lineage or visibility
receipts. They can reveal scenario structure or omitted records. Restrict access
to the source bundle and store independently of the public export directory.

## Evaluation references

Scenar's coverage and intent-grading commands accept explicit consumer results
linked to source evidence. Their formats are documented in
[ground truth and coverage](attack-ground-truth.md#qualified-packs-replay-and-coverage).
Downstream normalization must retain the source references needed for that linkage;
a normalized record ID alone does not identify a Scenar native observation.

Qualification checks generation acceptance and emitted evidence, independently of
Detect's decisions. Public views and normalized derivatives of one capture share
that capture's ancestry; they are not independent evaluation samples. Use
[lineage and split validation](data-generation.md#inspect-lineage-and-validate-splits)
with the restricted metadata when organizing experiments.
