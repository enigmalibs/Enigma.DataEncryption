# CODE-REVIEW-1E70 — [Low] Duplicated argument guards

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-1e70-shared-argument-guards`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** SOLID-02 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § SOLID-02

## Objective

Each argument guard exists once.

## Context & constraints

- Exception types, parameter names and messages do not change.

## Steps

1. Add `Internal/MLKemKeyCredential.cs` and `Internal/CostParameters.cs`; use the existing `RsaPemCredential.Validate`.
2. Delete the private copies.

## Acceptance criteria

- No private copy of a guard is left.
- The argument tests pass unchanged.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- The null checks on streams: one line each.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
