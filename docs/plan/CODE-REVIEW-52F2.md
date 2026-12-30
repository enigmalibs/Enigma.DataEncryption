# CODE-REVIEW-52F2 — [Low] Limits accept zero or negative

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-52f2-limits-validation`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** EXC-05 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § EXC-05

## Objective

A bound that can never accept a container is refused when it is set.

## Context & constraints

- The signatures do not change.

## Steps

1. Validate the six `init` accessors with the `field` keyword.
2. Test each property at -1, 0 and 1.
3. Document the exception.

## Acceptance criteria

- Each property rejects 0 and negative values with its own name as `ParamName`, and accepts 1.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Upper limits on the bounds.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
