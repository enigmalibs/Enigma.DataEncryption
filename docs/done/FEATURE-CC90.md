# FEATURE-CC90 — NuGet packaging scripts

**Branch:** `feature/feature-cc90-pack-scripts` · **Plan:** [`docs/plan/FEATURE-CC90.md`](../plan/FEATURE-CC90.md)

## Summary

`packaging/pack.sh`, `pack.ps1` and `pack.bat` clean the repository and write the package to `artifacts/`. They follow
the Enigma.Icons scripts, reduced to one library.

## Files/modules touched

- created: `packaging/pack.sh`, `packaging/pack.ps1`, `packaging/pack.bat`
- modified: `docs/RELEASE.md` §4, `CLAUDE.md` (*Project layout*)

## Deviations & follow-ups

- **`pack.bat` was not run**, and `pack.ps1` ran on PowerShell 7.6 for Linux, not on Windows PowerShell 5.1. Both keep
  the structure and syntax of the Enigma.Icons scripts. Run `packaging\pack.bat` once on Windows before relying on it.

## Build/test evidence

- Baseline: see `docs/done/FEATURE-8706.md`.
- Build: 0 warnings, 0 errors. Whole suite: 14138 of 14138 passed.
- In scratch clones holding an old package, a leftover `bin/` file and an untracked file:

| Case | `pack.sh` | `pack.ps1` |
|---|---|---|
| Success, from `/` (sh) and from inside `artifacts/` (ps1) | exit 0, one `.nupkg`, leftovers gone | the same |
| No `<Version>` | exit 1, nothing deleted | exit 1, nothing deleted |
| Copy inside another repository | exit 1, nothing deleted | exit 1, nothing deleted |
| `dotnet` not on the `PATH` | exit 1, nothing deleted | exit 1, nothing deleted |
| Compile error | exit 1, no package | exit 1, no package |

- `pack.ps1` is ASCII and parses without error; `pack.bat` is CRLF; `pack.sh` is executable.

## Decisions taken at build time

None beyond the plan.
