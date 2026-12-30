# CODE-REVIEW-7479 — [Critical] Wrappers delete unopened file

## Summary

The fourteen file wrappers now delete an output only after they have opened it. Before, a failure to open the output deleted it: encrypting a file onto itself destroyed the only copy, and a read-only or locked output was lost.

A call whose two paths are the same now throws `ArgumentException` on `outputPath` before opening anything. When the output is a link to the input, opening it fails with `IOException` and the file survives.

## Files/modules touched

- Modified: `src/Enigma.DataEncryption/DataEncryptionFileExtensions.cs`, `docs/guides/file-operations.md`, `CLAUDE.md`.
- Tests: created `Services/FileWrapperUnopenedOutputTests.cs`; `Services/DataEncryptionFileExtensionsTests.cs` shares its list of wrappers.

## Deviations & follow-ups

- **Behaviour change for the release notes:** the same path twice raised `IOException` through the task; it now raises `ArgumentException` at the call.
- `CLAUDE.md` also gets the correction of its `docs/review/` line, left over from `FEATURE-CC7F`.
- Not run on Windows. There, the link test is skipped, and the path comparison ignores case.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14155 of 14155 passed (17 new cases).
- Against the previous code, 16 of the 17 new cases fail; the other one checks the case rule for file names.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| How are links detected? | By the exclusive open, not by resolving them | It also covers hard links, and resolving links is not available on `netstandard2.0` |
