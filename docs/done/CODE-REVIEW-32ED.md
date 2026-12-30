# CODE-REVIEW-32ED — [Medium] Document blocking derivation

## Summary

The documentation now says that key derivation runs on the calling thread, how long that takes, that cancellation is not seen meanwhile, and that a desktop application should start the call with `Task.Run`. No text claims that the services are fully asynchronous any more.

## Files/modules touched

- Comments: the PBKDF2, Argon2, RSA and hybrid interfaces in `src/Enigma.DataEncryption/Services/`.
- Documents: `README.md`, `docs/guides/README.md`, `docs/guides/password-based.md` (new section with a sample), `docs/guides/rsa.md`, `docs/guides/hybrid.md`.

## Deviations & follow-ups

- The branch is `review/code-review-32ed-blocking-derivation`. The branch first created, `review/code-review-32ed-document-blocking-derivation`, starts from the red commit `f9efca9` (see `CODE-REVIEW-CBED`) and holds no commit of its own.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14201 of 14201 passed. No code changed.
- Every guide and README sample compiles, the new one included.
- The durations are the review's measurements: PBKDF2 377 ms and Argon2 409 ms before the task is returned, about 0.6 s to import an encrypted key exported by Enigma.Core.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Exact durations in the interface comments? | "some hundreds of milliseconds" | They depend on the machine |
