# CODE-REVIEW-6330 — [Low] Oversized, slow failure suites

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-6330-split-failure-suites`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** TEST-03 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § TEST-03

## Objective

No test class of the four exceeds about 500 lines, and no single sweep dominates the run.

## Context & constraints

- Test methods move; none is removed, merged or weakened.

## Steps

1. Record the list of test cases.
2. Split the classes along their existing section comments.
3. Give the parts of each hybrid sweep their own classes, and check that together they cover every offset.
4. Compare the list of test cases.

## Acceptance criteria

- Every case that existed before still runs.
- The four files are gone or below about 500 lines.
- The whole suite is measurably faster.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- The other test files, which are between 500 and 610 lines.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
