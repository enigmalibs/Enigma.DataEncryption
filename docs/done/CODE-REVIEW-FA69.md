# CODE-REVIEW-FA69 — [High] I/O errors read as bad container

## Summary

When the caller's stream fails while the header is read, the caller now gets the stream's own exception. Before, a lost connection or a disposed stream was reported as a malformed container.

The header reader remembers the exception the stream threw and lets that instance through. A stream that ends early and a bad length field are still `DataEncryptionFormatException`.

## Files/modules touched

- Modified: `src/Enigma.DataEncryption/Internal/HeaderReader.cs`, the six interfaces in `src/Enigma.DataEncryption/Services/` (comments), `docs/format.md` §9.
- Tests: created `Services/InputStreamFailureTests.cs`.

## Deviations & follow-ups

- **Behaviour change for the release notes:** code that caught `DataEncryptionFormatException` to handle a failing stream must now catch the stream's exception.
- The change touches the `netstandard2.0` build, whose suite is run once for all the fixes in `FEATURE-1A11`.

## Build/test evidence

- Build: 0 warnings, 0 errors, both target frameworks.
- Suite: 14200 of 14200 passed (45 new cases).
- Against the previous code, 40 of the 45 new cases fail; the other five cover the payload, which was already right.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| How is a stream failure recognised? | By instance, recorded where it is thrown | The exception types are the same in both cases, and message text is not a contract |
