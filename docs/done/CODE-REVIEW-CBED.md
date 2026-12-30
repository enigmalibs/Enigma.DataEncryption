# CODE-REVIEW-CBED — [Medium] Duplicated key transport

## Summary

RSA wrapping and unwrapping, and ML-KEM encapsulation and decapsulation, now exist once each, with their error translation. The RSA, ML-KEM and hybrid services call them and lost about 280 lines between them.

## Files/modules touched

- Created: `Internal/RsaKeyTransport.cs`, `Internal/MLKemKeyTransport.cs`.
- Modified: `Services/RsaDataEncryptionService.cs`, `Services/MLKemDataEncryptionService.cs`, `Services/HybridDataEncryptionService.cs`, `Internal/RsaPemCredential.cs` (comment), `CLAUDE.md`.

## Deviations & follow-ups

- Exception types, parameter names and inner exceptions are unchanged. Three messages have a common wording for both methods.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14201 of 14201 passed, with no test changed. It covers each translation for both users, the golden vectors and the clearing of keys.
- No service calls `EncryptOaep`, `DecryptOaep`, or the ML-KEM `Encapsulate` and `Decapsulate` directly.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Services or static helpers? | Static internal classes that receive the Enigma.Core service | They hold no state, and the injected factories stay in the services |
