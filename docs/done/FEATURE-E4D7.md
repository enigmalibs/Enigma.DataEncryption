# FEATURE-E4D7 — Icon for the NuGet package

**Branch:** `feature/feature-e4d7-package-icon` · **Plan:** [`docs/plan/FEATURE-E4D7.md`](../plan/FEATURE-E4D7.md)

## Summary

The package carries the 128 × 128 px Enigma.DataEncryption icon, shown on nuget.org and in package managers.

## Files/modules touched

- created: `packaging/icon/enigma-data-encryption-128.png`
- modified: `src/Enigma.DataEncryption/Enigma.DataEncryption.csproj`, `docs/RELEASE.md` §4, `CLAUDE.md`

## Deviations & follow-ups

None.

## Build/test evidence

- Baseline: see `docs/done/FEATURE-8706.md`.
- Build: 0 warnings, 0 errors. Whole suite: 14138 of 14138 passed.
- `packaging/pack.sh` in a scratch clone: the nuspec holds `<icon>enigma-data-encryption-128.png</icon>`, the file is at
  the root of the package, and its SHA-256 equals that of the Branding file. The clean step left the icon in place.

## Decisions taken at build time

None beyond the plan.
