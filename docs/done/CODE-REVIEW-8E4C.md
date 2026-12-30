# CODE-REVIEW-8E4C — [Low] Formatting and style drift

## Summary

The code matches the configured style: `dotnet format` finds nothing left to change, except the namespace rule that the project breaks on purpose. The two settings that differed from the house `.editorconfig` are aligned.

## Files/modules touched

- `.editorconfig`, and 49 C# files in `src/` and `tests/`: braces, line breaks, unused `using` directives, 18 test fields renamed to `_camelCase`, and small simplifications.

## Deviations & follow-ups

- IDE0130 (namespace matches folder) still reports 32 files. The flat `Enigma.DataEncryption` namespace is deliberate.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- `dotnet format whitespace --verify-no-changes` exits 0. The style check at `info` level reports IDE0130 only.
- Suite: 14244 of 14244 passed.
- The compiled library was compared with the one from the commit before: 433 methods for `netstandard2.0` and 339 for `net10.0`, none with a different method body.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Rename the test fields by hand? | By script, file by file | `dotnet format` cannot apply the naming rule |
