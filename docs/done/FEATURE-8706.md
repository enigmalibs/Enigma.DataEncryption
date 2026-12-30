# FEATURE-8706 — Drop the net8.0 target framework

**Branch:** `feature/feature-8706-drop-net8` · **Plan:** [`docs/plan/FEATURE-8706.md`](../plan/FEATURE-8706.md)

## Summary

`net10.0` is now the only modern .NET target: the library builds for `netstandard2.0` and `net10.0`, and the tests run
on `net10.0`. .NET 8 and .NET 9 applications still install the package and get the `netstandard2.0` build, which has
the same public API. No code changed.

## Files/modules touched

- modified: `src/Enigma.DataEncryption/Enigma.DataEncryption.csproj`
- modified: `tests/Enigma.DataEncryption.UnitTests/Enigma.DataEncryption.UnitTests.csproj`
- modified: `CLAUDE.md` (test count, *Target frameworks & dependencies*, *Build & test*), `README.md`
  (*Installation*), `docs/RELEASE.md` (§1, §4)

## Deviations & follow-ups

- No permanent test covers the `netstandard2.0` build. It passes today (below); run it again when an
  `#if NETSTANDARD2_0` branch changes.
- `RELEASENOTES.md` and the package notes are written by the release item.

## Build/test evidence

- **Run baseline**, on `feature/2026-12-30-net10-core3-review-release` at `5fb35b5`:
  - `dotnet build Enigma.DataEncryption.slnx -c Release --no-incremental`: 0 warnings, 0 errors.
  - `dotnet test --solution Enigma.DataEncryption.slnx -c Release --no-build`: `net10.0` 14136 total, 14136 passed.
    `net8.0` did not start, so the command exits with 1: this machine has no .NET 8 runtime. With
    `DOTNET_ROLL_FORWARD=Major` the `net8.0` build passes 14136 of 14136 on .NET 10.
- After the change: 0 warnings, 0 errors; 14136 total, 14136 passed, 0 failed, 0 skipped.
- In a scratch copy whose test project references the `netstandard2.0` build: 14136 of 14136 passed. The target of the
  loaded assembly was checked.
- The suite ran as four parallel parts of the test executable, whose totals add up to the full count.

## Decisions taken at build time

None beyond the plan.
