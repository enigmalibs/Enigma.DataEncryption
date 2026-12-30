# FEATURE-9C06 — Upgrade to Enigma.Core 3.0.1

**Status:** DONE
**Type:** FEATURE
**Branch:** `feature/feature-9c06-enigma-core-301`
**Run:** feature/2026-12-30-net10-core3-review-release

## Objective

The library builds on Enigma.Core 3.0.1 instead of 1.1.0, with the same public API, the same container format and the
same documented failures.

## Context & constraints

- Two major versions separate 1.1.0 and 3.0.1. Enigma.Core's `docs/migrations/1.1.0-to-2.0.0.md` and
  `2.0.0-to-3.0.0.md` list what breaks. What reaches this repository:

| Change | Effect here |
|---|---|
| `IPublicKeyService` takes an `RsaKey` handle instead of PEM text | `RsaDataEncryptionService`, `HybridDataEncryptionService`, the RSA test doubles and fixtures |
| A private-key passphrase is given once, at `RsaKey.ImportPrivateKeyPem` | The wrong-passphrase failure moves from the unwrap to the import |
| `GenerateRsaKeyPair` became `GenerateRsaKey`, which refuses sizes below 2048 bits | Fixtures, the 512-bit and 1024-bit test keys, the guides |
| The algorithm factories have one method, `Create` | `CipherResolver` and test doubles that implement a factory |
| Encrypted private-key PEMs use PBES2 with 600,000 iterations | Reading an encrypted PEM costs about 0.6 s per call |

- **The 24 committed fixtures are not regenerated or edited.** They prove that containers written by 1.0.0 still open.
- `docs/format.md` §9 separates a PEM that cannot be parsed (`ArgumentException`, passed through) from one that
  cannot be decrypted (`DataDecryptionException`). Both must keep working when the import becomes a separate step.

## Steps

1. Set `Enigma.Core` to 3.0.1 in `Directory.Packages.props` and rebuild.
2. Import the PEM into an `RsaKey` inside the two services, within the `try` that translates the failure.
3. Move the test doubles and fixtures to the new API; make the keys below 2048 bits with the platform's RSA.
4. Correct the documentation comments, `CLAUDE.md`, `README.md` and every guide sample that uses the old API.
5. Check each guide sample against the public API of this library and of Enigma.Core 3.0.1.

## Acceptance criteria

- `Enigma.Core` is at 3.0.1 and the public API of this library is unchanged.
- The committed fixtures pass byte for byte, and no test was deleted or skipped.
- A PEM that cannot be parsed still raises `ArgumentException`; a wrong or missing passphrase still raises
  `DataDecryptionException` with the cause inside.
- No document about the current state shows an Enigma.Core member that no longer exists.
- The solution builds with 0 warnings and the whole suite passes.

## Out of scope

- Overloads that take an `RsaKey`, the test packages, and the version of this library.

## Decisions taken autonomously

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Change the RSA parameters to `RsaKey`? | No, keep the PEM strings | Nothing in the upgrade forces it, and every caller would have to change | Replacing the parameters |
| How do the tests get 512-bit and 1024-bit keys? | `System.Security.Cryptography.RSA` | Enigma.Core still imports them, and generating them keeps the fixture inventory unchanged | Committed PEM files; dropping the tests |
| Name the PEM parameter in Enigma.Core's `ArgumentException`? | Left as it is | Documented behaviour today, and §9 says these exceptions pass through | Catch and rethrow |
