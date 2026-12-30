# CODE-REVIEW-A55E — [Medium] Test stack on xUnit 4

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-a55e-xunit-4`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** TEST-02 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § TEST-02

## Objective

The test project uses the house test stack.

## Context & constraints

- The two versions move together: they share the Microsoft Testing Platform version.
- Test-only: the package does not change.

## Steps

1. Bump the two packages, remove `coverlet.collector` from both files, and rewrite the comments that explain the old cap.
2. Fix what the new analyzers report.
3. Run the suite and one coverage run.
4. Rewrite the CLAUDE.md paragraph about the pin.

## Acceptance criteria

- The same number of tests runs before and after, all passing.
- A coverage run produces a report.
- No file mentions the old cap or `coverlet.collector` as current.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- `ParallelMode.All`: the default stays `collections`.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
