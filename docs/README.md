# Documentation

## Use Scenar

- [Cloud emulation](cloud-emulation.md) covers AWS STS, S3 and CloudTrail with Floci and Scaleway IAM with Mockway.
- [Synthetic ITDR scenarios](cloud-emulation.md#synthetic-itdr-scenarios) produce observations for the Sigma rules.
- [Dataset generation](data-generation.md): families, controls, visibility, audits,
  resume, lineage, splits, preflight, runtime measurements and host smoke checks.
- [Authoring and ground truth](attack-ground-truth.md): ATT&CK mappings, private
  intent, background activity and raw generation.
- [Storage and exports](storage.md): disk/S3 publication, retrieval and RustFS.
- [EvidenceForge setup](evidenceforge-sync.md): backend identity, requirements and
  compatibility checks.
- [Consumer contract](consumer-contract.md): exported telemetry, restricted
  provenance and the normalization boundary.
- [Reference tools](reference-tools.md): investigation packs, replay, reference
  evaluation and compatibility aliases.

## Develop and release

- [Contributing](../CONTRIBUTING.md): environment, checks and documentation policy.
- [Release procedure](releasing.md): builds, archive checks and verification.
- [Acknowledgements](../ACKNOWLEDGEMENTS.md): attribution, notices and provenance.
- [Regression catalogue](../packs/regressions.json): optional archive checks and
  their coverage limits.
