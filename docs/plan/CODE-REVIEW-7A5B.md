# CODE-REVIEW-7A5B — [Low] Costs above the read limits

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-7a5b-document-write-costs`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** SEC-02 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § SEC-02

## Objective

A caller who raises a cost learns that the reader needs matching limits.

## Context & constraints

- Refusing such costs would break callers who already decrypt with wider limits.

## Steps

1. Extend the parameter comments, file wrappers included.
2. Add a paragraph with a sample to `docs/guides/password-based.md`.
3. Test the round trip: refused with the default limits, accepted with wider ones.

## Acceptance criteria

- Each cost parameter names its default read limit.
- The test shows both outcomes.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Rejecting the costs at encryption.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
