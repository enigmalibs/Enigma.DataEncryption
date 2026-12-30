# FEATURE-CC7F — Full solution review & fix planning

**Status:** DONE
**Type:** FEATURE
**Branch:** `feature/feature-cc7f-solution-review`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

A review of the whole solution with the house `/review` process, and one planned roadmap item per finding.

## Context & constraints

- It runs after `FEATURE-8706`, `FEATURE-9C06`, `FEATURE-CC90` and `FEATURE-E4D7`, so that it covers the code that
  ships.
- `/review` never changes code. This item writes the report and the plans; the `CODE-REVIEW` items fix the code.
- `FEATURE-F612`, the planned adversarial audit, is a different and deeper piece of work. It stays `TODO`.
- Containers written by 1.0.0 and 1.1.0 are in use: no fix may change the format.

## Steps

1. Review every dimension that applies, inline, and write `docs/review/2026-12-30-solution.md` and its HTML rendering.
2. For each finding, add one `CODE-REVIEW-HHHH` item, ordered by severity, with the severity in its title, and write
   its plan with this run's marker.
3. Add the release item after them. Its version depends on what the findings change.

## Acceptance criteria

- The report follows the `review-standards` structure and every finding has a location, a consequence, a fix and a rule.
- Every finding has exactly one roadmap item, whose title starts with its severity.
- Nothing outside `docs/` changes.

## Out of scope

- Fixing anything.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| One item with a phase per finding, or one item per finding? | One item per finding | The owner asked for it, and Enigma.Core's 2026-12-26 review was planned this way | The `dev-workflow` default, one item with phases |
| Review before or after the upgrade? | After | Findings on replaced code would be wasted, and the new code would go unreviewed | Before planning |
| Where are the findings planned? | In this item's own commit | They do not exist until the review has run | A second planning commit on the run branch |
