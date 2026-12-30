# CODE-REVIEW-9038 — [Medium] Sweeps accept silent success

## Summary

The four corruption sweeps now fail when a damaged container decrypts. They used to accept that silently.

A shared helper, `CorruptionSweep`, builds the damaged copies, checks that the intact container decrypts, and lists every copy that was not rejected. The sweeps found no such copy: the library was right, the tests just could not have told.

## Files/modules touched

- Tests created: `Services/CorruptionSweep.cs`, `Services/CorruptionSweepTests.cs`.
- Tests modified: `Services/{Hybrid,MLKem,Password,Rsa}FailureTests.cs`.

## Deviations & follow-ups

- The sweeps are renamed `EveryCorruptionIsRejectedWithADocumentedException`, because the old name described the weaker check.
- The helper checks several copies at a time. The hybrid sweep was the longest test of the suite; the rest of the speed work is `CODE-REVIEW-6330`, which is built next, before the other Medium items, because it shortens every later test run.

## Build/test evidence

- Build: 0 warnings, 0 errors.
- Suite: 14207 of 14207 passed (6 new cases, which test the helper).
- The helper is shown to fail when a damaged copy decrypts, when another exception escapes, when the intact container does not decrypt, and when there is nothing to check.
- Candidates left out are only those identical to the intact container.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Parallel inside the test, or more test classes? | Inside the test | The hybrid classes share one collection, so xUnit runs them in sequence |
