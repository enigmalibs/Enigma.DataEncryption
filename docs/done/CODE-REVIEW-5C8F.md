# CODE-REVIEW-5C8F — [Low] Split the file extensions

## Summary

The file wrappers are now in one file per method, next to one file with the shared file handling. The largest has under 200 lines; there was one of 741. Callers see no difference.

## Files/modules touched

- Created: `src/Enigma.DataEncryption/DataEncryptionFileExtensions.{Pbkdf2,Argon2,Rsa,MLKem,Hybrid}.cs`.
- Modified: `src/Enigma.DataEncryption/DataEncryptionFileExtensions.cs`.
- Documents: `CLAUDE.md` (project layout).

## Deviations & follow-ups

- **The extension-block syntax was tried and not kept.** The review recommended it on condition that the compiled public API stays identical, and it does not: the compiler adds 12 public nested types with generated names to each target framework. `ServiceCollectionExtensions` is therefore unchanged.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14244 of 14244 passed, with no test changed.
- Public API of the compiled library, compared before and after with a script: 170 entries, identical, for `netstandard2.0` and `net10.0`.
- A line-by-line comparison shows that only `using` directives, class declarations and section separators differ.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Extension blocks in spite of the added types? | No | They bring callers nothing, and a public type cannot be removed again without a breaking change |
