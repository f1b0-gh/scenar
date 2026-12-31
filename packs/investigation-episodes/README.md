# Investigation episodes

The pack is implemented in `scenar.evaluation.pack`; its recipe and contracts are
installed under `scenar/resources/investigation-episodes`. Preparation freezes the
selected scenarios and backend before generation.

The full pack contains six families and two seeds, 9501 and 9502. Every capture
is evaluated with available/withheld/late authorization contexts, four reference
policies and budgets 0/4/16/64. The 576 comparison slots represent 12 attempted
native captures. Rejected captures remain in denominators and the attempt ledger.

The generator sees one neutral scenario name because EvidenceForge uses the
name to seed background activity. For each seed the following pairs have
identical generator inputs and public candidate feeds.

| Families | Difference visible through the trusted broker |
| --- | --- |
| `benign_only` and `unauthorized` | One grant matches the records path. The other covers a different path. |
| `mixed` and `independent_job_shells` | Only the mixed case has a grant for the first job. |

This leaves eight distinct public feeds across 12 captures. Withheld or late
approvals cannot justify distinguishing the members of either pair by the
decision deadline.

The simulated `Inventory.cmd --keep-alive` batch job keeps one command
interpreter available throughout a workflow. Each discovery and archive
process points to its job's shell. The shared-parent family deliberately
uses the same shell for both jobs. The commands only appear in generated
records. [Run the full pack](../../docs/evidenceforge-sync.md#check-the-investigation-workflows)
to exercise single jobs, mixed approvals, separate shells, a shared parent and
one episode spanning two hosts.

Qualification reconciles RDP admission, session/process ancestry, commands,
archive-file effects and required records before policies run. An archive command
alone does not satisfy the file-evidence obligation. Episode membership and scoring
contracts are private; shared process ancestry alone does not merge episodes.

[Grade investigation decisions](../../docs/reference-tools.md#grade-investigation-decisions)
to compare action counts for each policy, visibility setting and query budget.
The same grader accepts decisions made from exported candidate feeds alone.
Keep each run and its grade report on the trusted side of the experiment.

Use `scenar prepare investigation-episodes --output RUN`, then `scenar run RUN`.
Generation requires a compatible pinned backend and a host satisfying its
filesystem requirements. See [reference tools](../../docs/reference-tools.md#investigation-pack-and-replay).

For archive parity, set `SCENAR_PARITY_ARCHIVE` to the preserved cohort identified
in the [regression catalogue](../regressions.json), then run
`uv run --locked pytest tests/test_investigation_parity.py`. This cohort is exposed
regression material, not an independent holdout.
