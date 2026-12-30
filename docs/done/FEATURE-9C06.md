# FEATURE-9C06 — Upgrade to Enigma.Core 3.0.1

**Branch:** `feature/feature-9c06-enigma-core-301` · **Plan:** [`docs/plan/FEATURE-9C06.md`](../plan/FEATURE-9C06.md)

## Summary

The library builds on Enigma.Core 3.0.1. Methods `0x03` and `0x05` now import the caller's PEM into an `RsaKey` before
they wrap or unwrap. The public API, the container format and the exception types are unchanged, and every container
written by 1.0.0 still opens.

## Files/modules touched

- created: `src/Enigma.DataEncryption/Internal/RsaPemCredential.cs`
- modified: `Directory.Packages.props`, `Services/{Rsa,Hybrid}DataEncryptionService.cs`,
  `Services/I{Rsa,Hybrid}DataEncryptionService.cs` (comments only)
- tests created: `Services/RsaKeyPems.cs`, `Services/Fixtures/rsa-2048-private-encrypted-traditional.pem`
- tests modified: the RSA and hybrid fixtures, doubles, golden-vector and failure suites,
  `KeyMaterialClearingTests.cs`, `GoldenVectorInventoryTests.cs`, `DataEncryptionFileExtensionsTests.cs`,
  `ServiceCollectionExtensionsTests.cs`
- docs: `docs/format.md` §9, `docs/guides/rsa.md`, `docs/guides/hybrid.md`, `CLAUDE.md`, `README.md`

## Deviations & follow-ups

- **The PEM parameter is named after all.** The plan left Enigma.Core's `ArgumentException` as it was. Enigma.Core 3.x
  calls its parameter `pem`, so `ParamName` would have changed from `publicKeyPem` / `privateKeyPem` to a name no
  method here has. The exception is raised again under the caller's parameter, with the original inside. For method
  `0x03` nothing changes; for the hybrid, `ParamName` is now `rsaPublicKeyPem` / `rsaPrivateKeyPem` instead of
  `publicKeyPem` / `privateKeyPem`. The release notes must say so.
- **`docs/format.md` §9 was reworded, not changed.** Two sentences described Enigma.Core 1.x and were no longer true.
  Every condition still maps to the same exception type.
- **Opening an encrypted PKCS#8 PEM written by Enigma.Core 3.x takes about 0.6 s per call.** The RSA guide says so.
- The hybrid method does not translate a public key that is too small, as §9 requires. It did not before either; the
  review (`FEATURE-CC7F`) covers it.
- `README.md`'s *What's new* callout still describes 1.1; the release item rewrites it.

## Build/test evidence

- Baseline: see `docs/done/FEATURE-8706.md` (14136 tests passed).
- `dotnet build Enigma.DataEncryption.slnx -c Release`: 0 warnings, 0 errors.
- Whole suite: 14138 total, 14138 passed, 0 failed, 0 skipped. The two new tests are the traditional encrypted PEM and
  its inventory row.
- The same suite against the `netstandard2.0` build, in a scratch copy: 14138 of 14138 passed.
- The 24 fixtures committed for 1.0.0 have no diff, and no public signature changed (`git diff` against `01ee0f7`).
- Samples, compiled in a scratch project against this library and Enigma.Core 3.0.1. Four rely on names the surrounding
  text introduces, which the project supplies. The six changed samples that generate keys were also run.

| File | Samples compiled | Signature listings, not compiled | Errors |
|---|---:|---:|---:|
| `docs/guides/dependency-injection.md` | 8 | 1 | 0 |
| `docs/guides/file-operations.md` | 7 | 1 | 0 |
| `docs/guides/header-inspection.md` | 6 | 1 | 0 |
| `docs/guides/hybrid.md` | 6 | 1 | 0 |
| `docs/guides/ml-kem.md` | 8 | 1 | 0 |
| `docs/guides/password-based.md` | 6 | 2 | 0 |
| `docs/guides/rsa.md` | 8 | 1 | 0 |
| `README.md` | 1 | 0 | 0 |
| **Total** | **50** | **8** | **0** |

## Decisions taken at build time

| Question | Chosen | Why | Alternatives rejected |
|---|---|---|---|
| Which name does an unreadable PEM report? | The caller's own parameter | `pem` matches nothing the caller wrote, and the hybrid takes two keys | Letting `pem` through; mapping back to Enigma.Core's old names |
| How to keep covering the traditional encrypted PEM, which Enigma.Core 3.x no longer writes? | A committed fixture made with OpenSSL | Key files from 1.x still exist and must open | Dropping the coverage |
| Report a wrong passphrase separately, now that it is possible? | No | §9 is a published contract, and callers catch `DataDecryptionException` | A new exception or `ArgumentException` |
