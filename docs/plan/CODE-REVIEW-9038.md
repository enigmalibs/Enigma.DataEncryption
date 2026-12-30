# CODE-REVIEW-9038 — [Medium] Sweeps accept silent success

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-9038-sweep-assertions`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** TEST-01 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § TEST-01

## Objective

A corrupted container that decrypts fails the sweep that produced it.

## Context & constraints

- Two kinds of candidate are not corrupted and are why the sweeps never asserted: a byte already equal to the value written, and the full-length "truncation".

## Steps

1. Put the candidate list and the assertion in one shared helper that skips candidates equal to the original.
2. Use it in the four sweeps.
3. Prove the helper: a decryption that succeeds on a corrupted candidate must fail the test.

## Acceptance criteria

- Every sweep asserts an exception for each corrupted candidate, and names the candidate on failure.
- No existing case is dropped.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- `MalformedContainerSweepTests`: it already asserts.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
