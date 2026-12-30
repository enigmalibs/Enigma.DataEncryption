# CODE-REVIEW-A55E — [Medium] Test stack on xUnit 4

## Summary

The tests run on xUnit 4 and version 2 of the Microsoft Testing Platform. The coverage package is no longer capped, and `coverlet.collector`, which collected nothing, is gone.

## Files/modules touched

- Build: `Directory.Packages.props`, `tests/Enigma.DataEncryption.UnitTests/Enigma.DataEncryption.UnitTests.csproj`.
- Documents: `CLAUDE.md` (the test packages, a coverage command, and the rule about the shared platform version).

## Deviations & follow-ups

- `RELEASENOTES.md` still names `coverlet.collector` in the 1.1.0 section. That is history and stays.

## Build/test evidence

- Versions: `xunit.v3` 3.2.2 → 4.0.4, `Microsoft.Testing.Extensions.CodeCoverage` 18.0.6 → 18.12.0. The built test project depends on Microsoft.Testing.Platform 2.5.3 only.
- Build: 0 warnings, 0 errors. The new analyzers report nothing.
- Suite: 14208 of 14208 passed, the same number as on xUnit 3.
- `dotnet test --solution … -- --coverage` passes the same 14208 tests in 25 s and writes a report: the library is at 97.3 % line and 91.6 % branch coverage.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Keep the warning about mismatched versions? | Yes, as a general rule | The failure looks like a success, and can come back with the next major version |
