# CODE-REVIEW-32ED — [Medium] Document blocking derivation

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-32ed-document-blocking-derivation`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** ASYNC-01 · **Severity:** Medium · locations and rationale in `docs/review/2026-12-30-solution.md` § ASYNC-01

## Objective

A caller learns from the documentation which part of a call is CPU-bound and how to keep it off a UI thread.

## Context & constraints

- A library does not decide to use the thread pool for its caller, so the code does not change.

## Steps

1. Add a remark to `IPbkdf2DataEncryptionService`, `IArgon2DataEncryptionService`, `IRsaDataEncryptionService` and `IHybridDataEncryptionService`.
2. Add a note, with a short sample for the password guide, to the matching guides and `docs/guides/README.md`.
3. Compile every guide sample.

## Acceptance criteria

- The four interfaces and their guides name the blocking step, the cancellation limit and the remedy.
- No text claims the services are fully asynchronous.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Moving the derivation to the thread pool inside the library.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Document, or wrap the derivation in `Task.Run`? | Document | A server would pay a thread switch per call for nothing, and the caller knows its threading model | `Task.Run` inside the services |
