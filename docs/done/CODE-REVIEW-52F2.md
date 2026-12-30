# CODE-REVIEW-52F2 — [Low] Limits accept zero or negative

## Summary

`DataEncryptionLimits` refuses a bound that is not greater than zero when it is set, with an `ArgumentOutOfRangeException` naming the property. Such a bound used to be accepted, and then rejected every container as malformed.

## Files/modules touched

- `src/Enigma.DataEncryption/DataEncryptionLimits.cs`, `docs/format.md` §8 (one sentence).
- Tests created: `Api/DataEncryptionLimitsTests.cs`.

## Deviations & follow-ups

- A caller that used 0 to block one method now gets an exception at start-up. This goes into the release notes.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14240 of 14240 passed (14 new cases). Each of the six bounds is tried with 0, -1, the smallest integer, 1 and the largest integer.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| List the six properties in the test? | No, reflection | A bound added later is tested too |
