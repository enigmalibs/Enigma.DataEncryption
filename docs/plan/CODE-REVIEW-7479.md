# CODE-REVIEW-7479 — [Critical] Wrappers delete unopened file

**Status:** TODO
**Type:** CODE-REVIEW
**Branch:** `review/code-review-7479-delete-unopened-output`
**Run:** feature/2026-12-30-net10-core3-review-release

**Finding:** EXC-01 · **Severity:** Critical · locations and rationale in `docs/review/2026-12-30-solution.md` § EXC-01

## Objective

A file wrapper never deletes or damages a file it did not open for writing.

## Context & constraints

- Losing an existing output when the *operation* fails (a wrong password, a cancellation) is documented and tested. It stays.
- The output handle must still be closed before the delete, or the delete fails on Windows.

## Steps

1. In `RunAsync`, open the output first and enter the cleaning `try` only after it is open.
2. In `ValidateTarget`, compare the two full paths (ignoring case on Windows) and throw `ArgumentException` on `outputPath` when they are equal.
3. Test all fourteen wrappers or, where the path is shared, one per method: same path, same file through a link, read-only output, output held open.
4. Update the XML comments, `docs/guides/file-operations.md` and the CLAUDE.md note on these wrappers.

## Acceptance criteria

- Encrypting or decrypting a file onto itself throws `ArgumentException` and leaves the file byte-identical.
- An output that cannot be opened is still there, byte-identical, after the exception.
- The existing cleanup tests pass unchanged.
- The build has no warning and the whole suite passes; no fixture and no byte of the format changes.

## Out of scope

- Writing to a temporary file and renaming it: it would change the documented overwrite behaviour.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Reject the same path, or only stop deleting? | Both | The fix alone leaves a confusing sharing error; the check alone misses links and locked files | Either one alone |
