# FEATURE-1A11 — Release 1.2.0

**Status:** DONE
**Type:** FEATURE
**Branch:** `feature/feature-1a11-release-120`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

The repository is ready to publish 1.2.0: version, notes, documentation and dependencies are final, and the package has been checked. Tagging, pushing and publishing stay with the maintainer.

## Context & constraints

- The owner's rule: 2.0.0 if the public API changes, 1.2.0 if it does not. No planned fix changes a signature.
- The release drops the `net8.0` build. .NET 8 and .NET 9 applications then use the `netstandard2.0` build.
- Enigma.Core moves from 1.1.0 to 3.0.1, two major versions. An application that also uses Enigma.Core directly has to migrate its own code.
- nuget.org resolves no relative link in a packed README.

## Steps

1. Compare the public API of the compiled library with the published 1.1.0 package. If it changed, release 2.0.0 instead and say why.
2. Refresh the dependencies that are not held back; record every change.
3. Set `<Version>` and `<PackageReleaseNotes>`, and add the new section to `RELEASENOTES.md`: fixes, behaviour changes, dependencies, compatibility.
4. Update the README (what's new, no relative link), `SECURITY.md`, `CLAUDE.md` and `docs/RELEASE.md`.
5. Compile every guide and README sample.
6. Pack into a throwaway folder, check the package, install it in a scratch project and decrypt a 1.0.0 container with it, then delete the folder.

## Acceptance criteria

- The API comparison is recorded and matches the version number.
- The package holds the right version, icon, README, license, notes and dependency versions, and there is no symbol package.
- The README has no relative link.
- The build has no warning and the whole suite passes.

## Out of scope

- `git tag`, `git push`, the final `dotnet pack` and `dotnet nuget push`: the maintainer runs them from `docs/RELEASE.md`.
- `FEATURE-F612`, the adversarial audit: it is not a condition for a release.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| 1.2.0 or 2.0.0? | 1.2.0, unless the API comparison finds a change | It is the owner's rule; the dropped `net8.0` build is stated as a compatibility change, and those applications still install the package | 2.0.0 because a target framework was dropped |
| Raise `Microsoft.Extensions.DependencyInjection.Abstractions` to 10.x or later? | No, stay on 9.0.18 | A library should ask for the lowest version it needs, and nothing here needs a newer one | Following the latest version |
