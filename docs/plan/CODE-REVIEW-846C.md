# CODE-REVIEW-846C — [Low] Stale four-method comments

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-846c-stale-comments`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** STYLE-01 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § STYLE-01

## Objective

Every comment about the methods matches the five that exist.

## Context & constraints

- Comments only.

## Steps

1. Correct the listed comments.
2. Search `src/`, `tests/` and `docs/` again for "four" and check each hit.

## Acceptance criteria

- No comment or current document counts four methods, services or header shapes.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- `docs/plan/` and `docs/done/`: they record what was true then.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
