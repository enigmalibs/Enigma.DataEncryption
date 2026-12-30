# FEATURE-E4D7 — Icon for the NuGet package

**Status:** TODO
**Type:** FEATURE
**Branch:** `feature/feature-e4d7-package-icon`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

The `Enigma.DataEncryption` package has an icon, shown on nuget.org and in package managers.

## Context & constraints

- Source: `Branding/Apps/final3/data-encryption/png/`, beside this repository, from 16 to 256 px. It is an in-house
  drawing, so it adds no third-party notice.
- NuGet takes a PNG or JPEG of at most 1 MB and recommends 128 × 128.
- `Enigma.Core` and `Enigma.Icons` keep theirs in `packaging/icon/`.

## Steps

1. Copy `enigma-data-encryption-128.png` unchanged to `packaging/icon/`.
2. Add `<PackageIcon>` and the packed item to the library csproj.
3. Add the icon to the package contents listed in `docs/RELEASE.md` §4.
4. Pack in a scratch clone with `packaging/pack.sh` and inspect the package.

## Acceptance criteria

- The nuspec names the icon and the package holds it at its root, byte for byte the Branding file.
- `git clean -dxf`, which the packaging scripts run, leaves the icon in place.
- The solution builds with 0 warnings and the whole suite passes.

## Out of scope

- An icon in the README.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Which size? | 128 px | NuGet recommends it, and the two sibling packages use it | 256 px: a larger file for a slot that never shows it; 64 px: blurred on high-density screens |
| Where does the file live? | `packaging/icon/` | Same place as the sibling repositories, and the Branding folder is outside this one | A link to the Branding folder |
