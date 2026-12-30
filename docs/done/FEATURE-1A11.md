# FEATURE-1A11 — Release 1.2.0

## Summary

The repository is ready to publish 1.2.0. The public API is identical to the published 1.1.0, so the owner's rule gives 1.2.0 and not 2.0.0. Tagging, pushing, the final pack and publishing are left to the maintainer.

## Files/modules touched

- `src/Enigma.DataEncryption/Enigma.DataEncryption.csproj`: version and package release notes
- `Directory.Packages.props`: PolySharp 1.16.0 → 1.17.1
- `RELEASENOTES.md`, `README.md`, `SECURITY.md`, `CLAUDE.md`

## Deviations & follow-ups

- `docs/RELEASE.md` needed no further change: the earlier items of this run already updated its target frameworks, packaging scripts and icon.
- The README had three relative links, which nuget.org does not resolve. They are now plain text or a link to `licenses.nuget.org`.
- Dropping `net8.0` counts as breaking under a strict reading of SemVer. The release notes state it under *Compatibility*.
- Not tested: `packaging/pack.bat`, and the library on Windows.

## Build/test evidence

- Build: 0 warnings, 0 errors. Suite: 14244 of 14244 passed on `net10.0`.
- The same suite against the `netstandard2.0` build, in a scratch copy: 14244 of 14244 passed.
- Public API compared with the 1.1.0 package from nuget.org: 170 entries, identical for `netstandard2.0` and `net10.0`.
- Every guide and README sample compiles against the built library.
- Trial package, since deleted: version 1.2.0, both target frameworks, README, license, icon and notes present, the expected dependency versions, no symbol package.
- That package, installed in a scratch `net10.0` application, decrypted four containers committed on 2026-07-28, before 1.0.0 was published: Argon2, PBKDF2, RSA and ML-KEM. A `net8.0` project restores and builds with it, on the `netstandard2.0` build.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| 1.2.0 or 2.0.0? | 1.2.0 | The API comparison found no difference |
| Raise the dependency injection packages? | No, 9.0.18 | Decided in the plan: nothing here needs a newer version |
