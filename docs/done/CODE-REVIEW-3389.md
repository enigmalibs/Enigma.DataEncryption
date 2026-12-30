# CODE-REVIEW-3389 — [Medium] Unverified plaintext warning

## Summary

Every `DecryptAsync` now says that its output cannot be trusted before the task has completed, and must be discarded when it fails. The behaviour itself is unchanged: it follows from streaming a payload whose authentication tag comes last.

## Files/modules touched

- Comments: the seven `DecryptAsync` members of the five interfaces in `src/Enigma.DataEncryption/Services/`.
- Documents: `README.md`, `docs/format.md` §7.2, `docs/guides/{password-based,rsa,ml-kem,hybrid}.md`.
- Tests created: `Services/UnverifiedPlaintextTests.cs`.

## Deviations & follow-ups

- The paragraph in `docs/format.md` describes what a reader must do. It changes no byte of the format.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14218 of 14218 passed (10 new cases: two for each of the five methods).
- The new tests show both halves of the warning: a wrong tag is reported after plaintext was written, and a modified payload byte reaches the output before the failure.
- Every guide and README sample compiles.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Where in the guides? | First of the notes | The word "discard" must be seen before the finer points |
