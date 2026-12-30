# CODE-REVIEW-CBED — [Medium] Duplicated key transport

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-cbed-shared-key-transport`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** SOLID-01 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § SOLID-01

## Objective

Each key-transport operation and its error translation exists once.

## Context & constraints

- A refactoring: exception types, parameter names and `InnerException` stay as they are. Message wording may be unified.
- The hybrid keeps its fixed OAEP-SHA-256 wrap, and `HybridKeyCombiner` is not touched.

## Steps

1. Add `Internal/RsaKeyTransport.cs` (wrap and unwrap) and `Internal/MLKemKeyTransport.cs` (encapsulate and decapsulate).
2. Use them from the RSA, ML-KEM and hybrid services and delete the private copies.
3. Update the CLAUDE.md layout.

## Acceptance criteria

- No service calls `EncryptOaep`, `DecryptOaep`, `Encapsulate` or `Decapsulate` directly.
- The failure, golden-vector and key-clearing suites pass unchanged.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- The shared encrypt and decrypt sequence of the five services: each reads in one place and differs in its credential handling.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
