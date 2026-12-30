using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The hybrid method given a credential it cannot use: a malformed, mismatched, encrypted or too small key, on
/// either side of the pair.
/// </summary>
/// <remarks>
/// Two credentials that can each be wrong on their own double what the single-primitive suites cover. An error
/// always names the parameter at fault, and an unusable public key leaves the output untouched.
/// </remarks>
/// <param name="keys">The shared key material.</param>
[Collection(HybridKeyCollection.Name)]
public sealed class HybridCredentialFailureTests(HybridKeyFixture keys)
{
    private const MLKemParameterSet Default = MLKemParameterSet.MLKem1024;

    /// <summary>
    /// An ML-KEM private key for a different parameter set, or of the wrong length, is a decryption error
    /// carrying Enigma.Core's own diagnosis — the same §9 rule the ML-KEM method applies, for the same
    /// reason.
    /// </summary>
    [Fact]
    public async Task AnUnusableMLKemPrivateKeyIsADecryptionErrorWithTheCauseInside()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);
        byte[] right = keys.MLKemPrivateKey(Default);

        foreach (byte[] key in new[]
                 {
                     new byte[1],
                     new byte[right.Length - 1],
                     new byte[right.Length + 1],
                     keys.MLKemPrivateKey(MLKemParameterSet.MLKem512),
                     keys.MLKemPrivateKey(MLKemParameterSet.MLKem768),
                 })
        {
            DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
                () => HybridTestData.DecryptToBytesAsync(keys.RsaPrivateKeyPem, key, container));

            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        }
    }

    /// <summary>
    /// An encrypted RSA PEM opened with the wrong passphrase, or with none, is a decryption error — the §9
    /// rule that an undecryptable PEM is not separable from a wrong key.
    /// </summary>
    [Fact]
    public async Task AnUndecryptableRsaPrivateKeyPemIsADecryptionErrorWithTheCauseInside()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.EncryptedPemRsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        DataDecryptionException wrongPassphrase = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.EncryptedRsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container,
                "not-the-passphrase".ToCharArray()));
        Assert.IsAssignableFrom<CryptographicException>(wrongPassphrase.InnerException);

        DataDecryptionException noPassphrase = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.EncryptedRsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container));
        Assert.IsAssignableFrom<CryptographicException>(noPassphrase.InnerException);
    }

    /// <summary>
    /// An RSA PEM that cannot be <b>parsed</b> keeps its own identity and propagates untouched — the
    /// credential-supply versus file-content split of §9, which the hybrid inherits verbatim.
    /// </summary>
    /// <remarks>
    /// The exception names <i>this</i> method's parameter. That matters most here: the hybrid takes two keys,
    /// so a report against a name neither of them has would leave the caller guessing which one is bad.
    /// </remarks>
    [Fact]
    public async Task AnUnparseableRsaPrivateKeyPemPropagatesUnwrapped()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        // Base64 that is not Base64. Enigma.Core reports it as an ArgumentException with the decoder's
        // FormatException nested below (1.0.0 let that one escape raw). §9 permits both; this pins which.
        ArgumentException malformed = await Assert.ThrowsAsync<ArgumentException>(
            () => HybridTestData.DecryptToBytesAsync(
                RsaTestData.MalformedPem, keys.MLKemPrivateKey(Default), container));

        Assert.Equal("rsaPrivateKeyPem", malformed.ParamName);
        Assert.NotNull(RsaTestData.FirstFormatException(malformed));

        foreach (string pem in new[] { RsaTestData.NotAPem, keys.RsaPublicKeyPem })
        {
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                () => HybridTestData.DecryptToBytesAsync(pem, keys.MLKemPrivateKey(Default), container));

            Assert.Equal("rsaPrivateKeyPem", exception.ParamName);
        }

        // A null or empty PEM never reaches the import, and is reported under the same name.
        Assert.Equal(
            "rsaPrivateKeyPem",
            (await Assert.ThrowsAsync<ArgumentException>(
                () => HybridTestData.DecryptToBytesAsync(
                    string.Empty, keys.MLKemPrivateKey(Default), container))).ParamName);
    }

    /// <summary>And the same distinction on the way out, for each of the two public keys in turn.</summary>
    [Fact]
    public async Task AnUnusablePublicKeyIsReportedAgainstTheKeyThatCausedIt()
    {
        byte[] plaintext = HybridTestData.Plaintext(64);

        // An unusable RSA public key names the RSA parameter. The decoder's FormatException stays nested.
        ArgumentException malformed = await Assert.ThrowsAsync<ArgumentException>(
            () => HybridTestData.EncryptToBytesAsync(
                "-----BEGIN PUBLIC KEY-----\nnot base64!!\n-----END PUBLIC KEY-----\n",
                keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default));

        Assert.Equal("rsaPublicKeyPem", malformed.ParamName);
        Assert.NotNull(RsaTestData.FirstFormatException(malformed));

        ArgumentException rsa = await Assert.ThrowsAsync<ArgumentException>(
            () => HybridTestData.EncryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default));
        Assert.Equal("rsaPublicKeyPem", rsa.ParamName);

        // An unusable ML-KEM public key is an argument error naming *that* parameter — the encrypt side has
        // no ambiguity to resolve, because Encapsulate takes the key and nothing else (§9).
        byte[] rightKemKey = keys.MLKemPublicKey(Default);
        foreach (byte[] key in new[]
                 {
                     new byte[1],
                     new byte[rightKemKey.Length - 1],
                     new byte[rightKemKey.Length + 1],
                     keys.MLKemPublicKey(MLKemParameterSet.MLKem512),
                 })
        {
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                () => HybridTestData.EncryptToBytesAsync(
                    keys.RsaPublicKeyPem, key, plaintext, Cipher.Aes256Gcm, Default));

            Assert.Equal("mlKemPublicKey", exception.ParamName);
            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        }
    }

    /// <summary>
    /// An RSA key whose modulus cannot hold a wrapped secret is the caller's unusable key, reported as
    /// method <c>0x03</c> reports it (<c>docs/format.md</c> §9), and before a byte is written.
    /// </summary>
    [Fact]
    public async Task ATooSmallRsaPublicKeyIsAnArgumentErrorAndWritesNothing()
    {
        // 64 bytes; OAEP-SHA-256 needs 98 for a 32-byte secret.
        (string publicKeyPem, _) = RsaKeyPems.GenerateWeak(512);

        using MemoryStream input = new(HybridTestData.Plaintext(64), writable: false);
        using MemoryStream output = new();

        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
            () => HybridTestData.Service().EncryptAsync(
                input, output, Cipher.Aes256Gcm, publicKeyPem, keys.MLKemPublicKey(Default), Default, null,
                TestContext.Current.CancellationToken));

        Assert.Equal("rsaPublicKeyPem", exception.ParamName);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        Assert.Equal(0, output.Length);
    }

    /// <summary>
    /// An unusable public key of either kind leaves the output stream untouched: both public-key operations
    /// precede the header, and therefore every write.
    /// </summary>
    [Fact]
    public async Task AnUnusablePublicKeyWritesNothing()
    {
        foreach ((string rsaPem, byte[] kemKey) in new[]
                 {
                     (RsaTestData.NotAPem, keys.MLKemPublicKey(Default)),
                     (keys.RsaPublicKeyPem, new byte[7]),
                 })
        {
            using MemoryStream input = new(HybridTestData.Plaintext(64), writable: false);
            using MemoryStream output = new();

            await Assert.ThrowsAnyAsync<ArgumentException>(
                () => HybridTestData.Service().EncryptAsync(
                    input, output, Cipher.Aes256Gcm, rsaPem, kemKey, Default, null,
                    TestContext.Current.CancellationToken));

            Assert.Equal(0, output.Length);
        }
    }

    /// <summary>
    /// A public key of the right length for another parameter set is refused under the one the caller named,
    /// so the parameter set and the ML-KEM key cannot silently disagree.
    /// </summary>
    [Fact]
    public async Task AnMLKemPublicKeyForAnotherParameterSetIsRefused()
    {
        byte[] plaintext = HybridTestData.Plaintext(64);

        foreach (MLKemParameterSet declared in HybridKeyFixture.AllParameterSets)
        {
            foreach (MLKemParameterSet actual in HybridKeyFixture.AllParameterSets)
            {
                if (declared == actual)
                {
                    continue;
                }

                ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                    () => HybridTestData.EncryptToBytesAsync(
                        keys.RsaPublicKeyPem, keys.MLKemPublicKey(actual), plaintext, Cipher.Aes256Gcm,
                        declared));

                Assert.Equal("mlKemPublicKey", exception.ParamName);
            }
        }
    }
}
