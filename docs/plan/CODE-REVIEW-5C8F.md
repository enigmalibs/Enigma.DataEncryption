# CODE-REVIEW-5C8F — [Low] Split the file extensions

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-5c8f-split-file-extensions`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** STYLE-02 · **Severity:** Low · locations and rationale in `docs/review/2026-12-30-solution.md` § STYLE-02

## Objective

Each receiver's wrappers are in their own file, in the house syntax.

## Context & constraints

- `DataEncryptionFileExtensions` is public: its name, its methods and their signatures must not change.

## Steps

1. Record the public API of the compiled library.
2. Split the class and convert it and `ServiceCollectionExtensions` to extension blocks.
3. Compare the public API, for both target frameworks.
4. Update the CLAUDE.md layout.

## Acceptance criteria

- A caller compiled against 1.1.0 finds every method it used.
- No file of the class exceeds about 250 lines.
- The API guards pass.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Renaming the class or one class per receiver: a breaking change.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Fix as the review recommends? | Yes | No constraint of this item speaks against it | Accepting the finding as it is |
