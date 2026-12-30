# FEATURE-CC90 — NuGet packaging scripts

**Status:** TODO
**Type:** FEATURE
**Branch:** `feature/feature-cc90-pack-scripts`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

One command, on Windows or Linux, that cleans the repository and writes the NuGet package to `artifacts/` at its root.

## Context & constraints

- Model: `Enigma.Icons/packaging` (`pack.sh`, `pack.ps1`, `pack.bat`), reduced to one library.
- `git clean -dxf` deletes every file git does not track, new files not yet added included. Whatever can be checked
  is checked before it runs.
- `.gitattributes` checks `.sh` and `.ps1` out as LF and `.bat` as CRLF. `artifacts/` is ignored.
- Windows PowerShell 5.1 reads a script without a byte-order mark as ANSI: `pack.ps1` stays ASCII.
- `docs/RELEASE.md` packs by hand today, and wants exactly one file: no `.snupkg`.

## Steps

1. Write the three scripts; `pack.sh` is executable.
2. Point `docs/RELEASE.md` §4 and `CLAUDE.md` at them.
3. Test them in scratch clones, never in the working repository.

## Acceptance criteria

- In a clone with leftover build output and an untracked file, the scripts remove both and leave exactly the
  `.nupkg` in `artifacts/`, from any current directory.
- A missing `<Version>`, a missing tool and a folder that is not a repository root each stop the script with a clear
  message and a non-zero exit code, before anything is deleted.
- `pack.ps1` is ASCII and uses only syntax Windows PowerShell 5.1 accepts; `pack.bat` is CRLF.
- The solution builds with 0 warnings and the whole suite passes.

## Out of scope

- Pushing to nuget.org, tagging, signing and CI.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Keep a list of libraries for a single one? | No, one name | This repository has one library and will not get another; the version comparison has nothing to compare | Copying the loop |
| Ask before cleaning, or run the tests? | Neither | The model does neither, and the runbook runs the tests just before | A prompt; a test step |
