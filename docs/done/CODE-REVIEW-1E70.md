# CODE-REVIEW-1E70 — [Low] Duplicated argument guards

## Summary

Each argument check exists once. The services and the file wrappers call the same internal copy, so they cannot start to report different errors.

## Files/modules touched

- Created: `src/Enigma.DataEncryption/Internal/MLKemKeyCredential.cs`, `src/Enigma.DataEncryption/Internal/CostParameters.cs`.
- Modified: `DataEncryptionFileExtensions.cs` and the PBKDF2, Argon2, ML-KEM and hybrid services.
- Documents: `CLAUDE.md` (project layout).

## Deviations & follow-ups

- None. Exception types, parameter names and messages are unchanged.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14218 of 14218 passed, with no test changed. The argument tests cover services and wrappers.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Pass the parameter names to `CostParameters`? | No, its own parameters carry the public names | The caller cannot swap two of the three Argon2 names by mistake |
