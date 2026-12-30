# CODE-REVIEW-5785 — [Medium] Hybrid: unusable RSA key error

## Summary

The hybrid now reports an RSA public key that is too small as an `ArgumentException` on `rsaPublicKeyPem`, as `docs/format.md` §9 and method `0x03` already did. It used to let Enigma.Core's `CryptographicException` through.

## Files/modules touched

- Modified: `Services/HybridDataEncryptionService.cs`, `Services/IHybridDataEncryptionService.cs` (comment).
- Tests: `Services/HybridFailureTests.cs`, one new test.

## Deviations & follow-ups

- **Behaviour change for the release notes:** the exception type changes for hybrid encryption with an RSA key below 784 bits.
- `CODE-REVIEW-CBED` merges this translation with the one of method `0x03`.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14201 of 14201 passed.
- Before the fix, the review's reproduction got a bare `CryptographicException` from the same call.

## Decisions taken at build time

None beyond the plan.
