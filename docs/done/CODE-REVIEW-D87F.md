# CODE-REVIEW-D87F — [Low] Late errors in char[] overloads

## Summary

The four `char[]` password overloads now check all their arguments at the call, in declaration order, like the `byte[]` overloads. They used to report everything but the password through the returned task.

## Files/modules touched

- `src/Enigma.DataEncryption/Services/Pbkdf2DataEncryptionService.cs`, `src/Enigma.DataEncryption/Services/Argon2DataEncryptionService.cs`.
- Tests created: `Services/PasswordOverloadValidationTests.cs`.

## Deviations & follow-ups

- The checks are written out in both overloads instead of moved to a method that takes the password check as an argument: each is one line, and calls a shared guard since `CODE-REVIEW-1E70`.
- A caller that starts the call without awaiting it now sees the exception earlier. This goes into the release notes.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14226 of 14226 passed (8 new cases, one for each overload).
- Against the previous code, the four `char[]` cases fail and the four `byte[]` cases pass.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Keep the detour through the `byte[]` overload? | No, the `char[]` overloads call the core method | The arguments are already checked |
