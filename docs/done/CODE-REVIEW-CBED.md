# CODE-REVIEW-CBED — [Medium] Duplicated key transport

## Summary

RSA wrapping and unwrapping, and ML-KEM encapsulation and decapsulation, now exist once each, with their error translation. The RSA, ML-KEM and hybrid services call them and lost about 280 lines between them.

## Files/modules touched

- Created: `Internal/RsaKeyTransport.cs`, `Internal/MLKemKeyTransport.cs`.
- Modified: `Services/RsaDataEncryptionService.cs`, `Services/MLKemDataEncryptionService.cs`, `Services/HybridDataEncryptionService.cs`, `Internal/RsaPemCredential.cs` (comment), `CLAUDE.md`.

## Deviations & follow-ups

- **The first commit of this item, `f9efca9`, was red and was merged into the run branch by mistake.** Five cases of `HybridFailureTests.AWrappedSecretThatIsNot32BytesIsAFormatError` failed, because a shared message no longer named the container's method byte. The script that ran the suite returned success in spite of the failures. The next commit repairs it, and the script now refuses to commit code that has not passed. `f9efca9` stays in the history: do not use it as a bisection point.
- Exception types, parameter names and inner exceptions are unchanged. Two messages have a common wording for both methods.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite after the repair: 14201 of 14201 passed (one fix cycle). No test was removed or relaxed; the RSA test gained the assertion the hybrid test had, that the message names the method byte. The suite covers each translation for both users, the golden vectors and the clearing of keys.
- No service calls `EncryptOaep`, `DecryptOaep`, or the ML-KEM `Encapsulate` and `Decapsulate` directly.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Services or static helpers? | Static internal classes that receive the Enigma.Core service | They hold no state, and the injected factories stay in the services |
