using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The ML-KEM method given a key that does not open the container — the case this whole construction was designed
/// around — or a public key it cannot use.
/// </summary>
/// <remarks>
/// <para>
/// <b>This is the phase the key-confirmation tag exists for.</b> FIPS 203 <i>implicit rejection</i> means
/// decapsulating with a well-formed but wrong private key <b>succeeds</b>, returning a different 32-byte
/// secret — <see cref="ImplicitRejectionMeansDecapsulationItselfCannotDetectTheWrongKey"/> demonstrates that
/// against Enigma.Core directly, so the premise is established rather than assumed. Without the tag the only
/// signal would be the GCM tag at the very end of the stream;
/// <see cref="TheWrongPrivateKeyFailsBeforeThePayloadIsRead"/> proves the tag gets there first, with a payload
/// stream that throws if it is touched at all.
/// </para>
/// <para>
/// The other theme is a row of <c>docs/format.md</c> §9: Enigma.Core reports a malformed private key, a key for
/// another parameter set, and a container whose parameter-set byte was edited as the <i>same</i>
/// <see cref="CryptographicException"/> from the <i>same</i> <c>Decapsulate</c> call. Two of those point in
/// opposite directions — one is the caller's fault, one the file's — so all of them are reported as
/// <see cref="DataDecryptionException"/> rather than guessed at from message text.
/// </para>
/// </remarks>
/// <param name="keys">The shared key material.</param>
// ReSharper disable once InconsistentNaming
[Collection(MLKemKeyCollection.Name)]
public sealed class MLKemCredentialFailureTests(MLKemKeyFixture keys)
{
    private const MLKemParameterSet Default = MLKemParameterSet.MLKem1024;

    /// <summary>All four ciphers.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<Cipher> Ciphers() => [.. MLKemTestData.AllCiphers];

    /// <summary>The three parameter sets.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<MLKemParameterSet> ParameterSets() => [.. MLKemKeyFixture.AllParameterSets];

    // --- Implicit rejection, and what catches it --------------------------------------------------------

    /// <summary>
    /// The premise of this phase, established against Enigma.Core rather than assumed: decapsulating with a
    /// well-formed private key of the <b>same</b> parameter set never fails. It returns a different 32-byte
    /// secret and reports nothing, which is precisely why a container needs the key-confirmation tag.
    /// </summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void ImplicitRejectionMeansDecapsulationItselfCannotDetectTheWrongKey(MLKemParameterSet parameterSet)
    {
        (byte[] encapsulation, byte[] right) = MLKemTestData.Encapsulate(keys.PublicKey(parameterSet), parameterSet);

        byte[] wrong = MLKemTestData.Decapsulate(
            encapsulation, keys.UnrelatedPrivateKey(parameterSet), parameterSet);

        Assert.Equal(DataEncryptionDefaults.DataKeySizeBytes, wrong.Length);
        Assert.NotEqual(right, wrong);
    }

    [Theory]
    [MemberData(nameof(Ciphers))]
    public async Task TheWrongPrivateKeyIsADecryptionError(Cipher cipher)
    {
        byte[] plaintext = MLKemTestData.Plaintext(256);
        byte[] container = await MLKemTestData.EncryptToBytesAsync(
            keys.PublicKey(Default), plaintext, cipher, Default);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => MLKemTestData.DecryptToBytesAsync(keys.UnrelatedPrivateKey(Default), container));

        // …and the other way round, so neither key is special.
        byte[] unrelatedContainer = await MLKemTestData.EncryptToBytesAsync(
            keys.UnrelatedPublicKey(Default), plaintext, cipher, Default);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => MLKemTestData.DecryptToBytesAsync(keys.PrivateKey(Default), unrelatedContainer));
    }

    /// <summary>
    /// <b>The headline assertion of this phase.</b> A wrong ML-KEM private key is rejected while the
    /// container's payload is still untouched — by the key-confirmation tag, because decapsulation succeeded.
    /// The payload here is a stream that throws if it is read at all, which turns "before a single payload
    /// byte is read" (<c>docs/format.md</c> §6.2) from a claim into a test. The exception message is checked
    /// too, so it is demonstrably the tag and not some earlier accident.
    /// </summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public async Task TheWrongPrivateKeyFailsBeforeThePayloadIsRead(MLKemParameterSet parameterSet)
    {
        byte[] container = await MLKemTestData.EncryptToBytesAsync(
            keys.PublicKey(parameterSet), MLKemTestData.Plaintext(8_192), Cipher.Aes256Gcm, parameterSet);

        using PoisonedPayloadStream input = new(container[..MLKemTestData.HeaderLengthOf(parameterSet)]);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => MLKemTestData.Service().DecryptAsync(
                input, output, keys.UnrelatedPrivateKey(parameterSet),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);
        Assert.Equal(0, output.Length);
    }

    /// <summary>The right key, by contrast, does read the payload — the stream double is not the reason above.</summary>
    [Fact]
    public async Task TheRightPrivateKeyDoesReachThePayload()
    {
        byte[] container = await MLKemTestData.EncryptToBytesAsync(
            keys.PublicKey(Default), MLKemTestData.Plaintext(64), Cipher.Aes256Gcm, Default);

        using PoisonedPayloadStream input = new(container[..MLKemTestData.HeaderLengthOf(Default)]);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<IOException>(
            () => MLKemTestData.Service().DecryptAsync(
                input, output, keys.PrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.True(input.PayloadWasRead);
    }

    /// <summary>
    /// A private key for a <b>different parameter set</b> cannot even be decapsulated with — the lengths
    /// disagree — so this one fails a step earlier than the wrong-key case above, and lands in the same place.
    /// Per the amended §9 it is a decryption error rather than an argument error, because Enigma.Core reports
    /// it identically to a container whose parameter-set byte was edited.
    /// </summary>
    [Fact]
    public async Task APrivateKeyOfADifferentParameterSetIsADecryptionError()
    {
        byte[] container = await MLKemTestData.EncryptToBytesAsync(
            keys.PublicKey(Default), MLKemTestData.Plaintext(64), Cipher.Aes256Gcm, Default);

        foreach (MLKemParameterSet other in new[] { MLKemParameterSet.MLKem512, MLKemParameterSet.MLKem768 })
        {
            DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
                () => MLKemTestData.DecryptToBytesAsync(keys.PrivateKey(other), container));

            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        }
    }

    /// <summary>
    /// A private key that is merely the wrong length is the same story: a decryption error carrying
    /// Enigma.Core's own diagnosis, not an <see cref="ArgumentException"/>. This is the clause of the
    /// interface's XML docs that PHASE04 amended, and it is asserted here so the amendment is not just prose.
    /// </summary>
    [Fact]
    public async Task APrivateKeyOfTheWrongLengthIsADecryptionErrorWithTheCauseInside()
    {
        byte[] container = await MLKemTestData.EncryptToBytesAsync(
            keys.PublicKey(Default), MLKemTestData.Plaintext(64), Cipher.Aes256Gcm, Default);
        byte[] right = keys.PrivateKey(Default);

        foreach (byte[] key in new[] { new byte[1], new byte[right.Length - 1], new byte[right.Length + 1] })
        {
            DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
                () => MLKemTestData.DecryptToBytesAsync(key, container));

            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        }
    }

    /// <summary>
    /// The hostile-sender case: an encapsulation that decapsulates perfectly, in a header whose tag was
    /// computed under a <i>different</i> secret. Only the key-confirmation tag can catch this, and it does so
    /// without reading the payload.
    /// </summary>
    [Fact]
    public async Task AHeaderTaggedUnderAnotherSecretIsCaughtByKeyConfirmation()
    {
        (byte[] encapsulation, _) = MLKemTestData.Encapsulate(keys.PublicKey(Default), Default);
        byte[] header = await MLKemTestData.BuildHeaderAsync(
            Default, encapsulation, FormatTestData.Sequence(0xA0, DataEncryptionDefaults.DataKeySizeBytes));

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => MLKemTestData.Service().DecryptAsync(
                input, output, keys.PrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);
    }

    // --- The caller's public key ------------------------------------------------------------------------

    /// <summary>
    /// An unusable public key is an argument error, not a container error — the encrypt side has no ambiguity
    /// to resolve, because <c>Encapsulate</c> takes the public key and nothing else (§9).
    /// </summary>
    [Fact]
    public async Task AnUnusablePublicKeyIsAnArgumentError()
    {
        byte[] plaintext = MLKemTestData.Plaintext(64);
        byte[] right = keys.PublicKey(Default);

        foreach (byte[] key in new[]
                 {
                     new byte[1],
                     new byte[right.Length - 1],
                     new byte[right.Length + 1],
                     keys.PublicKey(MLKemParameterSet.MLKem512),
                 })
        {
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                () => MLKemTestData.EncryptToBytesAsync(key, plaintext, Cipher.Aes256Gcm, Default));

            Assert.Equal("publicKey", exception.ParamName);
            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        }
    }

    /// <summary>An unusable public key leaves the output stream untouched — the encapsulation precedes every write.</summary>
    [Fact]
    public async Task AnUnusablePublicKeyWritesNothing()
    {
        using MemoryStream input = new(MLKemTestData.Plaintext(64), writable: false);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<ArgumentException>(
            () => MLKemTestData.Service().EncryptAsync(
                input, output, Cipher.Aes256Gcm, new byte[7], Default, null,
                TestContext.Current.CancellationToken));

        Assert.Equal(0, output.Length);
    }

    /// <summary>
    /// A public key of the right length for another parameter set is refused under the one the caller named —
    /// so the parameter set and the key cannot silently disagree.
    /// </summary>
    [Fact]
    public async Task APublicKeyForAnotherParameterSetIsRefused()
    {
        byte[] plaintext = MLKemTestData.Plaintext(64);

        foreach (MLKemParameterSet declared in MLKemKeyFixture.AllParameterSets)
        {
            foreach (MLKemParameterSet actual in MLKemKeyFixture.AllParameterSets)
            {
                if (declared == actual)
                {
                    continue;
                }

                ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                    () => MLKemTestData.EncryptToBytesAsync(
                        keys.PublicKey(actual), plaintext, Cipher.Aes256Gcm, declared));

                Assert.Equal("publicKey", exception.ParamName);
            }
        }
    }
}
