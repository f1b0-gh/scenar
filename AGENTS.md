- Keep documentation current and in English. Archive plans and notes in `.local/`.

## Shared skills

Read the relevant guides from the [skills-dev](https://github.com/f1b0-gh/skills-dev)
checkout at `../skills-dev` relative to the Scenar repository root.
Scenar's contracts, dependency constraints and validation commands take precedence
over shared examples.

- For Python implementation and review, read `../skills-dev/skills/python/SKILL.md`
  and the [Scenar-specific Python guidelines](skills/python/SKILL.md).
- For dependency or environment changes, read `../skills-dev/skills/uv/SKILL.md`.
- For linting and formatting, read `../skills-dev/skills/ruff/SKILL.md`.
- For Rust, read `../skills-dev/skills/rust-discipline/SKILL.md` and consult
  relevant references in `../skills-dev/skills/rust-skills/`.
- For ClickHouse SQL, read `../skills-dev/skills/clickhouse-sql/SKILL.md`.

## Antislop

Before completing code changes, run the pinned Antislop tool and policy from
`~/codex/lo` (`scripts/check-antislop.py` and `config/antislop.json`).
Scan the changed source and tests; adapt file selection to this repository.
Review findings in context, fix relevant issues, and explain false positives.
Report an unavailable tool or an unfinished scan instead of claiming a pass.
