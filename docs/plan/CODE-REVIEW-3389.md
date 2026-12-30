# CODE-REVIEW-3389 — [Medium] Unverified plaintext warning

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-3389-unverified-plaintext`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** SEC-01 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § SEC-01

## Objective

No caller can read the stream API's documentation without learning that the output is untrusted until the task completes.

## Context & constraints

- Streaming decryption cannot avoid this without buffering the whole payload, which the library promises not to do.

## Steps

1. Add the warning to the seven `DecryptAsync` members.
2. Add it to the four method guides, the README and `docs/format.md` §7.2.
3. Pin the behaviour with a test, so that the warning stays true.

## Acceptance criteria

- The seven members, the four guides, the README and the format document carry the warning.
- A test shows a tampered tag throwing after plaintext was written.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- A buffering or two-pass decryption mode: a new feature.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
