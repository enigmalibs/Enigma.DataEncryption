# FEATURE-8706 — Drop the net8.0 target framework

**Status:** TODO
**Type:** FEATURE
**Branch:** `feature/feature-8706-drop-net8`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

Make `net10.0` the only modern .NET target of the library and of its test project.

| Project | Before | After |
|---|---|---|
| `Enigma.DataEncryption` | `netstandard2.0;net8.0;net10.0` | `netstandard2.0;net10.0` |
| `Enigma.DataEncryption.UnitTests` | `net8.0;net10.0` | `net10.0` |

## Context & constraints

- .NET 8 has been out of support since 2026-11-10, and Enigma.Core dropped `net8.0` in 3.0.0. The owner asked for
  this change.
- A .NET 8 or .NET 9 application still installs the package: it gets the `netstandard2.0` build, which has the same
  public API.
- The library has `#if NETSTANDARD2_0` branches (constant-time comparison, buffer clearing, the span overloads of
  the header reader). No test runs them: the test project loads the modern build.

## Steps

1. The library and test csprojs: target frameworks, and the comments that name them.
2. The documents that describe the current state: `CLAUDE.md`, `README.md`, `docs/RELEASE.md`. The release notes
   of 1.0.0 and 1.1.0, finished plans and completion records describe the past and stay as they are.
3. Run the whole suite once against the `netstandard2.0` build, in a scratch clone.

## Acceptance criteria

- No project targets `net8.0`, and no document about the current state says that one does.
- The suite passes against the `netstandard2.0` build.
- The solution builds with 0 warnings and the whole suite passes.

## Out of scope

- The version, the package notes and `RELEASENOTES.md`: the release item writes them.
- Dropping `netstandard2.0`.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| `net10.0` is already a target: what does "replace" mean? | Remove `net8.0` | The only reading that changes something, and the one Enigma.Core and Enigma.Icons applied | Asking |
| Drop `netstandard2.0` too? | No | It keeps .NET Framework, .NET 8 and .NET 9 consumers | `net10.0` alone |
| Test the `netstandard2.0` build permanently? | No, once | A test project cannot target .NET Standard; the house rule is that a warning-free build proves it | A second test project |
