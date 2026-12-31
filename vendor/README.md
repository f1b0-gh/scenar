# EvidenceForge source and qualification

Scenar pins the official Cisco Talos EvidenceForge v3.0.0 release as the
`vendor/evidenceforge/` Git submodule. The standalone generator, Studio source, published
examples, upstream tests, license and lockfiles come from commit
`f91a368d63f980f6d4e71e49f692ea2392b2cf77`. Studio desktop installers are
available separately. [Upstream release](https://github.com/Cisco-Talos/EvidenceForge/releases/tag/v3.0.0)

All 4,882 regular files were checked byte-for-byte against the tagged Git archive.
The import is unmodified. The source and wheel distributions of Scenar exclude
the vendor directory. The [import record](evidenceforge-source.json) identifies
the Git tree and archive checksum. The [Scenar pin](../toolchains/evidenceforge-vendored.json)
identifies package version 3.0.0, behavior revision 638, generator source,
packaged examples and dependency lock. Its Git revision field is null so the
same pin works with the exported directory and an upstream checkout.

## Run the paired LSASS qualification

From the Scenar source checkout, use a fresh scratch directory for the two
environments and generated records. The test verifies backend acceptance, a
native audit of process and session linkage, bundle integrity and public export.

```sh
git submodule update --init vendor/evidenceforge
uv sync --locked
scratch=$(mktemp -d)
export SCENAR_EVIDENCEFORGE="$PWD/vendor/evidenceforge"
unset UV_PROJECT_ENVIRONMENT
export EFORGE_SPOOL_DIR="$scratch/spool"
mkdir -m 700 "$EFORGE_SPOOL_DIR"
uv sync --locked --project "$SCENAR_EVIDENCEFORGE"
.venv/bin/scenar backend check --backend "$SCENAR_EVIDENCEFORGE" \
  --pin toolchains/evidenceforge-vendored.json
.venv/bin/scenar dataset prepare examples/dataset-lsass.yaml --output "$scratch/dataset" \
  --backend "$SCENAR_EVIDENCEFORGE" --pin toolchains/evidenceforge-vendored.json
.venv/bin/scenar dataset run "$scratch/dataset" --backend "$SCENAR_EVIDENCEFORGE"
.venv/bin/scenar verify "$scratch/dataset"
.venv/bin/scenar export-public "$scratch/dataset" --output "$scratch/public"
```

In the [recorded 3.0.0 run](qualification.json), both original LSASS cases passed backend acceptance and native audit.
The release checkout verified 182 files in its LSASS bundle. Its 16-file public export included
38 Sysmon process-access events, 14 targeting LSASS. In the investigation
pack, all four fixed scenarios validated and then failed in the generator
with exit 21 during RDP teardown. A direct `eforge generate` run reproduced
the error outside Scenar. The development workspace verified 184 files in its
LSASS bundle and 352 files in its RDP diagnostic bundle. Those retained manifests include the
development workspace's maturity field. The default generation pin now selects [3.2.0](../docs/evidenceforge-sync.md#active-pin). See the
[qualification record](qualification.json) and the
[Studio visualizer guide](../docs/evidenceforge-sync.md#studio-network-visualizer-in-v300).

## Refreshing the source

1. Resolve the requested upstream release tag to its full commit. For a fork
   release, also record the fork URL and its exact commit. Export with
   `git archive COMMIT` and compare every extracted file and its contents with
   the archive before updating the submodule to that commit.
2. Run `scenar backend inspect` on the exported tree, check the candidate pin
   against both the export and the checkout, and record the Git tree and
   checksums in the import record.
3. Validate the branch-office example, run the LSASS pair, and compare the old
   and new backends with the [native compatibility matrix](../docs/evidenceforge-sync.md#compare-backends).
   Retain failed cases. Review schema and behavior changes before updating the
   active and packaged pins together. Frozen datasets retain their recorded pins.
4. Regenerate the Nickel event contracts if the authored schema changed.
   Run the Scenar suite and Studio topology and renderer tests against the
   tagged source. Keep detailed logs in the gitignored `.local/` directory.
