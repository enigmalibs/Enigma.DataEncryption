# CODE-REVIEW-6330 — [Low] Oversized, slow failure suites

## Summary

The four oversized test classes are now eleven, split along their own section comments, and none has more than 438 lines. The slow sweeps check several damaged containers at a time.

## Files/modules touched

- Tests deleted: `Services/{HybridFailureTests,RsaFailureTests,MLKemFailureTests,DataEncryptionFileExtensionsTests}.cs`.
- Tests created: `Services/Hybrid{SecretCombination,CredentialFailure,Tampering,LengthField}Tests.cs`, `Services/{Rsa,MLKem}{CredentialFailure,Tampering}Tests.cs`, `Services/FileWrapper{RoundTrip,Cleanup,Argument}Tests.cs`, and the calls they share in `Services/FileWrapperCalls.cs`.
- Tests modified: `Services/CorruptionSweep.cs`, `Services/CorruptionSweepTests.cs`, `Services/PasswordFailureTests.cs`, `Services/FileWrapperUnopenedOutputTests.cs`.
- Documents: `CLAUDE.md` (the names of two test classes).

## Deviations & follow-ups

- The plan wanted each part of a hybrid sweep in a class of its own. The sweeps stay whole and run in parallel inside `CorruptionSweep` instead: the hybrid classes share one collection, so more classes would not have run at the same time.
- The four `EditingAnyHeaderByteIsDetected` tests use the same helper. They check the same offsets with the same assertion.
- Built before the remaining Medium items, because it shortens every later test run.

## Build/test evidence

- Build: 0 warnings, 0 errors.
- Suite: 14208 of 14208 passed. Compared with the run before, by test name without the class: no case is missing, one is added (the test of the header edits).
- Time for the whole suite on the same machine, run in parallel parts: 34 s after `CODE-REVIEW-32ED`, 19 s now. The longest test took 32 s and takes 6 s.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| One key fixture per class, to run them in parallel? | No, the shared collections stay | It would generate the RSA keys again for each class |
