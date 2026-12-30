# CODE-REVIEW-7A5B — [Low] Costs above the read limits

## Summary

Each key-derivation cost now documents the highest value that decryption accepts by default, and which limit to raise. The behaviour is unchanged: encryption still accepts higher costs.

## Files/modules touched

- Comments: `src/Enigma.DataEncryption/Services/IPbkdf2DataEncryptionService.cs`, `src/Enigma.DataEncryption/Services/IArgon2DataEncryptionService.cs`, `src/Enigma.DataEncryption/DataEncryptionFileExtensions.cs`.
- Documents: `docs/guides/password-based.md` (new section with a sample).
- Tests created: `Services/CostsAboveReadLimitsTests.cs`.

## Deviations & follow-ups

- None.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14244 of 14244 passed (4 new cases, one for each cost: refused with the default limits, decrypted with wider ones).
- Every guide and README sample compiles, the new one included.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Real key derivation in the tests? | No, a stand-in | The costs above the limits mean ten million iterations or more than 1 GiB of memory |
