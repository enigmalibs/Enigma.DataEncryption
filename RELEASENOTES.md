# Enigma.DataEncryption v1.2.0 Release Notes

This release fixes a data loss in the file methods, makes errors more precise, and moves to **Enigma.Core 3.0.1**.
The public API and the container format are unchanged: containers written by 1.0.0 and 1.1.0 decrypt as before.
**We recommend this update to everyone who uses the file methods.**

## Fixes

- **A file method could delete a file it had not written.** When `EncryptFileAsync` or `DecryptFileAsync` could
  not open the output, because it was read-only, in use or the input itself, the clean-up deleted that existing
  file. Encrypting a file onto itself destroyed the only copy. The clean-up now deletes only an output that the
  call has opened.
- **A failing input stream was reported as a malformed container.** A network or disk error while the header was
  read became a `DataEncryptionFormatException`. The stream's own exception now reaches the caller.
- **The hybrid method reported an RSA public key that is too small** as a `CryptographicException`. It is now an
  `ArgumentException` that names the parameter, as in the RSA method.
- **The `char[]` password overloads reported some wrong arguments late**, through the returned task. They now
  throw at the call, like the `byte[]` overloads.

## Behaviour changes

No signature changed. Code that relies on one of these details needs a look:

- The same path for input and output is refused with an `ArgumentException` at the call.
- An exception from the input stream is no longer a `DataEncryptionException`. If you catch only that type around
  a decryption, catch `IOException` as well.
- A `DataEncryptionLimits` bound of zero or less throws `ArgumentOutOfRangeException` when it is set. It used to
  be accepted, and then rejected every container.
- For an unreadable PEM, the hybrid method now names its own parameter, `rsaPublicKeyPem` or `rsaPrivateKeyPem`.
- The documentation now says three things it did not: plaintext is written before it is verified, so discard the
  output of a failed decryption; key derivation runs on the calling thread; and very high derivation costs need
  wider limits to decrypt.

## Dependencies

- **Enigma.Core 1.1.0 → 3.0.1.** If your application also calls Enigma.Core directly, or implements one of its
  interfaces, read its release notes first: versions 2.0.0 and 3.0.0 have breaking changes. The
  BouncyCastle.Cryptography minimum stays at 2.7.0.
- Private keys that Enigma.Core 2.0.0 or later exports with a passphrase use a stronger, slower protection. Each
  decryption with such a key takes about half a second longer. Encrypted keys from earlier versions still work.
- `Microsoft.Extensions.DependencyInjection.Abstractions` stays at 9.0.18, on purpose.
- Not part of the package: PolySharp 1.16.0 → 1.17.1, xunit.v3 3.2.2 → 4.0.4,
  Microsoft.Testing.Extensions.CodeCoverage 18.0.6 → 18.12.0, and coverlet.collector is removed.

## Compatibility

- **Target frameworks: `netstandard2.0` and `net10.0`.** The `net8.0` build is gone, because support for .NET 8
  ended in November 2026. Applications on .NET 8 and .NET 9 still install the package and get the
  `netstandard2.0` build, with the same public API. The whole test suite passes against that build.
- **The public API is identical to 1.1.0**, compared entry by entry for both target frameworks.
- **The container format is unchanged**, version `0x10`. The containers committed with 1.0.0 still decrypt.

## Version

`1.2.0`. The package also has an icon now.

# Enigma.DataEncryption v1.1.0 Release Notes

A dependency release. Enigma.DataEncryption now builds on **Enigma.Core 1.1.0**, which raises the
**BouncyCastle.Cryptography** floor to **2.7.0**. No public API was added, removed or changed, and the
container format is untouched — every container written by 1.0.0 decrypts unchanged. One observable
behaviour changed as a consequence of the upgrade, and it is spelled out under *Compatibility*.

## Dependencies

- **Enigma.Core 1.0.0 → 1.1.0** — which raises **BouncyCastle.Cryptography 2.6.2 → 2.7.0** transitively.
  This is the reason for the release: Enigma.Core supplies every cryptographic primitive this library uses,
  and its own 1.1.0 was published to pick up BouncyCastle 2.7.0.
- **`Microsoft.Extensions.DependencyInjection.Abstractions` held at 9.0.18**, deliberately. Bumping it would
  raise a second consumer-visible dependency floor in a release whose purpose is the BouncyCastle move.
- Test-only tooling, **not redistributed** and therefore not part of the package's dependency floors:
  `coverlet.collector` 6.0.4 → 10.0.1, and `Microsoft.Testing.Extensions.CodeCoverage` 18.0.4 → 18.0.6.

## Compatibility

- **No public API was added, removed or changed.** No type, member, parameter or default moved.
- **Target frameworks are unchanged** — `netstandard2.0`, `net8.0` and `net10.0`. None was added or dropped.
- **The minimum `BouncyCastle.Cryptography` is now 2.7.0.** Consumers pinned to 2.6.x must upgrade. This is
  the one consumer-visible floor this release moves, and it is why the version is 1.1.0 rather than a patch.
- **The container format is unchanged** — format version `0x10`, every header shape byte-for-byte identical,
  every constant the same. **Containers written by 1.0.0 decrypt unchanged**, verified against the 24
  containers committed as test fixtures under 1.0.0 / BouncyCastle 2.6.2, every one of which passes
  unmodified under 2.7.0.
- **Behaviour change — an unparseable PEM's exception type.** A PEM whose Base64 body is invalid now raises
  **`ArgumentException`**, naming the offending parameter, where 1.0.0 raised a bare **`FormatException`**.
  BouncyCastle 2.7.0's PEM reader wraps the decoder's failure in an `IOException`, which Enigma.Core maps to
  `ArgumentException`; the original `FormatException` is preserved as a nested inner exception. This affects
  the RSA and hybrid methods, on both the encrypt and decrypt sides.

  **The documented contract is unchanged.** `docs/format.md` §9 has always permitted *either*
  `ArgumentException` or `FormatException` for a PEM that cannot be parsed — only which branch fires has
  changed, so this is not a breaking change. Code that catches `ArgumentException` (or both) is unaffected;
  code that catches `FormatException` alone should be widened.

# Enigma.DataEncryption v1.0.0 Release Notes

The first public release of **Enigma.DataEncryption** — a .NET library that encrypts arbitrary data and
streams into a self-describing binary container: a header carrying everything a reader needs to decrypt,
followed by an AEAD payload. Every credential type follows one idiom — pick the service that matches your
credential, hand it an input stream, an output stream and the credential — and every method derives or
transports or combines a 32-byte data key, then encrypts the payload with a 256-bit block cipher in GCM
mode. It is built on [Enigma.Core](https://www.nuget.org/packages/Enigma.Core), which supplies every
cryptographic primitive; BouncyCastle backs Enigma.Core but never appears on this library's public surface.

## Feature overview

- **Password-based encryption** — `IPbkdf2DataEncryptionService` (PBKDF2-HMAC-SHA256, 600,000 iterations
  by default) and `IArgon2DataEncryptionService` (Argon2id v1.3, 3 passes over 64 MiB across 4 lanes by
  default, RFC 9106's second recommended option). Each call draws a fresh 16-byte salt and writes it with
  the cost parameters into the header, so decryption needs nothing but the container and the password.
  Both accept a `byte[]` or a `char[]` password, and clear the key material they derive.
- **RSA encryption** — `IRsaDataEncryptionService` transports a freshly generated data key under
  RSAES-OAEP, with the padding hash **selectable at encryption time and recorded in the header**:
  SHA-256 (the default), SHA-384 or SHA-512. SHA-1 is rejected and its wire byte reserved. Because the
  hash travels in the container, decryption takes no hash argument. Note that a larger hash needs a
  larger modulus — RFC 8017 requires `2·hLen + 34` bytes, so RSA-1024 is too small for SHA-384 and
  SHA-512, while RSA-2048 and above accept all three. PEM-encoded keys are taken directly, and encrypted
  private-key PEMs are supported through an optional `keyPassword`.
- **Post-quantum ML-KEM encryption** — `IMLKemDataEncryptionService` establishes the data key by ML-KEM
  key encapsulation (FIPS 203) at parameter set 512, 768 or 1024, taking the encapsulated shared secret
  as the data key directly. FIPS 203 implicit rejection means decapsulation with a wrong key *succeeds*
  and yields a different secret; the header's key-confirmation tag is what turns that into a clean,
  immediate failure.
- **True RSA + ML-KEM hybrid encryption** — `IHybridDataEncryptionService` is the strongest option the
  library offers, and the only method taking two credentials. It wraps a random 32-byte secret under the
  recipient's RSA public key with RSAES-OAEP-SHA256, encapsulates a second secret against their ML-KEM
  public key, and **combines both** into the data key with a split-key PRF — the XOR of two
  domain-separated HMAC-SHA256 outputs, one keyed by each secret, over a transcript binding both
  ciphertexts. If either key is a value the attacker does not hold, the data key is indistinguishable from
  random, so the container survives a quantum break of RSA *and* a classical break of ML-KEM. Both private
  keys are required to decrypt, and they fail in different places: a wrong RSA key is caught by the OAEP
  unwrap, while a wrong ML-KEM key reaches the key-confirmation tag, because implicit rejection lets its
  decapsulation succeed. `docs/format.md` §3.5.1 specifies the combiner and §3.5.2 states its rationale.
- **Four AEAD ciphers** — AES-256, Twofish-256, Serpent-256 and Camellia-256, each in GCM mode with a
  12-byte nonce and a 128-bit tag, selected per call through the `Cipher` enum and recorded in the header.
- **An authenticated, self-describing container** — the **complete header is passed as GCM associated
  data**, so editing any byte of it — the cipher, the iteration count, the salt — is an authentication
  failure rather than a slower or weaker decryption. A 16-byte **key-confirmation tag** in the header
  gives uniform, fast wrong-credential detection before a single payload byte is read, and makes the
  construction key-committing, which plain GCM is not.
- **Bounded, hostile-input-safe reads** — every cost and length field read from a header is validated
  against `DataEncryptionLimits` before any allocation or key-derivation work is done, so the cost of
  decrypting a container is capped by the reader rather than dictated by whoever wrote it. The defaults
  admit at most 10,000,000 PBKDF2 iterations and 1 GiB of Argon2 memory; a header asking for more is
  rejected before a byte is allocated. `DataEncryptionLimits.Default` is the shared instance, and every
  decrypt operation — and the inspector — accepts a stricter one.
- **Header inspection without decryption** — `IEncryptedDataInspector` parses a container's header and
  returns an `EncryptedDataHeader` with no credential at all, for the detect-then-dispatch pattern and for
  gating on derivation cost before you commit to paying it.
- **File-path helpers** — fourteen `DataEncryptionFileExtensions` wrappers covering every method, opening
  asynchronous `FileStream`s, creating or overwriting the output, and deleting a partial output on any
  failure including cancellation.
- **Asynchronous, cancellable, observable** — every operation is `async` and takes an optional
  `IProgress<int>` (payload bytes processed) and a `CancellationToken`. All six services are stateless
  and safe for concurrent use, so a single instance can be shared across an application.
- **Dependency injection in one call** — `AddEnigmaDataEncryption()` registers all six services, and the
  Enigma.Core factories they depend on, as singletons using `TryAdd`, so any of them can be overridden.

## Compatibility

- Targets **.NET Standard 2.0**, **.NET 8.0**, and **.NET 10.0**.
- Built on **Enigma.Core 1.0.0** and **Microsoft.Extensions.DependencyInjection.Abstractions 9.0.18**.
- No target framework was dropped — this is the first release.

### Not compatible with `Enigma.Cryptography.DataEncryption`

Enigma.DataEncryption is the successor to `Enigma.Cryptography.DataEncryption`, but its **binary format is
deliberately different, and containers written by the predecessor cannot be read by this release.** The
format changed in ways that are not expressible as a compatible extension:

- the complete header is now authenticated as AEAD associated data, so every header byte is covered by
  the payload tag;
- a key-confirmation tag was added to the header, making the construction key-committing;
- the RSA data key is wrapped with RSAES-OAEP rather than PKCS#1 v1.5, under a padding hash the header
  records;
- Argon2's memory cost is recorded in **KiB** rather than bytes.

Each of those changes the bytes on the wire. Rather than risk mis-reading an old file, this release rejects
them outright: the format-version byte is `0x10`, and the values `0x01`–`0x0F` are **reserved for legacy
containers**. That reservation is the mechanism by which a future release could add read-only support for
predecessor files without a second format-version bump — a container declaring a reserved version raises
`DataEncryptionFormatException` today rather than being read as something it is not.

`docs/format.md` in the repository is the normative specification of the container format.

## Version

- Initial release: **1.0.0**.
