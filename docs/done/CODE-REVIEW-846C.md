# CODE-REVIEW-846C — [Low] Stale four-method comments

## Summary

No comment counts four methods any more. The public comment on `Cipher` also says correctly which other algorithms a caller can choose: the RSA hash and the ML-KEM parameter set.

## Files/modules touched

- Comments in `src/Enigma.DataEncryption/`: `Cipher.cs`, `Internal/HeaderWriter.cs`, `Internal/PayloadCipher.cs`, `Services/EncryptedDataInspector.cs`, `Services/MLKemDataEncryptionService.cs`.
- Comments in the tests: `Internal/RandomSourceTests.cs`, `Services/{GoldenVectorInventory,EncryptedDataInspector,PasswordFailure,RsaTampering,MLKemTampering}Tests.cs`, `Services/ContainerMethodHarness.cs`.
- Documents: `CLAUDE.md` (project layout).

## Deviations & follow-ups

- Three comments were not in the finding and had the same fault; they are corrected too.
- `CLAUDE.md` still says that `PHASE05` of `FEATURE-11B6` covered four methods. That was true then, and the text says so.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14244 of 14244 passed. Only comments changed.
- A search for "four" in `src/`, `tests/` and the current documents leaves only ciphers, bytes, factories, inputs and overloads.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Replace "four" by "five"? | Mostly no count at all | A count goes stale with the next method |
