# CODE-REVIEW-5785 — [Medium] Hybrid: unusable RSA key error

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-5785-hybrid-small-rsa-key`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** EXC-03 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § EXC-03

## Objective

The hybrid reports an unusable RSA public key as `docs/format.md` §9 prescribes.

## Context & constraints

- Built before SOLID-01, so that the refactoring moves two identical behaviours.

## Steps

1. Add the translation around the hybrid's wrap.
2. Test it with a 512-bit key, and check that nothing is written to the output.

## Acceptance criteria

- A 512-bit RSA key raises `ArgumentException` with `ParamName` `rsaPublicKeyPem` and the cause as `InnerException`.
- The output stream is untouched.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- A minimum RSA key size: it would refuse keys that work today.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
