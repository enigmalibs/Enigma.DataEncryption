# CODE-REVIEW-8E4C — [Low] Formatting and style drift

**Status:** DONE
**Type:** CODE-REVIEW
**Branch:** `review/code-review-8e4c-style-drift`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** STYLE-03 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § STYLE-03

## Objective

`dotnet format` finds nothing to change.

## Context & constraints

- Last of the review items, so that it formats the final code once.
- The flat `Enigma.DataEncryption` namespace (IDE0130) is deliberate.

## Steps

1. Align `.editorconfig` with the house file.
2. Run `dotnet format whitespace`, then `dotnet format style` for the reported rules except IDE0130.
3. Review the diff: no change of behaviour.

## Acceptance criteria

- `dotnet format whitespace --verify-no-changes` exits 0.
- The style check reports only IDE0130.
- The suite passes on the reformatted code.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Making these rules fail the build.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
