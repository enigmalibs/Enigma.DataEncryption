# CODE-REVIEW-D87F — [Low] Late errors in char[] overloads

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-d87f-char-overload-validation`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** EXC-04 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § EXC-04

## Objective

Both password overloads report the same argument mistake in the same way.

## Context & constraints

- Exception types and parameter names do not change, only when they are raised.

## Steps

1. Extract the checks of each `byte[]` overload into a private method taking the password check as its only difference, and call it from both.
2. Extend the argument tests to assert a synchronous throw, in declaration order, for the `char[]` overloads.

## Acceptance criteria

- Every argument mistake throws synchronously from all eight overloads.
- With several mistakes, the first parameter is the one reported.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Anything not listed in the finding.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
