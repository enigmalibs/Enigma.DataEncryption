# CODE-REVIEW-FA69 — [High] I/O errors read as bad container

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-fa69-header-read-failures`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** EXC-02 · **Severity:** High · locations and rationale in `docs/review/2026-12-30-solution.md` § EXC-02

## Objective

A `DataEncryptionFormatException` says something about the container, never about the stream it came from.

## Context & constraints

- Enigma.Core reports a short read as a plain `IOException` and an out-of-range length as a plain `InvalidOperationException`, so the type alone cannot tell the two cases apart.
- The error mapping of `docs/format.md` §9 for real container errors does not change.

## Steps

1. Record the inner stream's exception in `TeeStream`, for every read overload.
2. Add a filter to both `catch` clauses of `HeaderReader.ReadAsync` so that a recorded exception propagates.
3. Test all five methods and the inspector with a stream that throws `IOException`, one that is disposed, and one that ends early.
4. State the rule in `docs/format.md` §9.

## Acceptance criteria

- An exception thrown by the caller's stream reaches the caller as the same instance.
- A truncated header and a bad length field still raise `DataEncryptionFormatException`.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Failures while the payload is read: they already propagate.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
