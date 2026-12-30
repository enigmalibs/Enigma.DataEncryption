using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Shows that <b>both</b> transported secrets genuinely reach the hybrid method's data key, and that a sender
/// cannot make the RSA half carry anything but a 32-byte secret.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why these tests matter more than any other of the hybrid suites.</b> A combiner that silently ignored one
/// of its two secrets would round-trip perfectly and pass every other test — while reducing the method to
/// whichever half it still used, which is the one failure this method exists to prevent. Both "wrong RSA key,
/// right ML-KEM key" and "right RSA key, wrong ML-KEM key" are below.
/// </para>
/// <para>
/// <b>Only one of that pair actually isolates a secret, though, and the suite says so rather than pretending
/// otherwise.</b> A wrong <i>RSA private key</i> is caught by OAEP before key confirmation is reached, so it
/// would fail even against a combiner that ignored the RSA secret entirely. A wrong <i>ML-KEM private key</i>
/// is different: implicit rejection means its decapsulation succeeds, the ciphertexts are unchanged, and only
/// the secret differs — so that one is a genuine isolation test. To get the same strength for the RSA half,
/// <see cref="TheRsaSecretContributesToTheDataKey"/> builds a hostile-sender container instead: the header is
/// sealed under a data key combined from a <i>different</i> RSA secret while the transcript stays byte-identical.
/// Between the two, each secret is shown to matter with everything else held fixed.
/// </para>
/// </remarks>
/// <param name="keys">The shared key material.</param>
[Collection(HybridKeyCollection.Name)]
public sealed class HybridSecretCombinationTests(HybridKeyFixture keys)
{
    private const MLKemParameterSet Default = MLKemParameterSet.MLKem1024;

    /// <summary>All four ciphers.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<Cipher> Ciphers() => [.. HybridTestData.AllCiphers];

    /// <summary>The three parameter sets.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<MLKemParameterSet> ParameterSets() => [.. HybridKeyFixture.AllParameterSets];

    // --- Both secrets contribute ------------------------------------------------------------------------

    /// <summary>
    /// <b>Right RSA key, wrong ML-KEM key → refused, at key confirmation, before a payload byte is read.</b>
    /// </summary>
    /// <remarks>
    /// This is an isolation test for the ML-KEM secret and not merely a wrong-credential test. Implicit
    /// rejection means the decapsulation <i>succeeds</i>; the RSA half unwraps correctly; both ciphertexts are
    /// exactly as written, so the combiner's transcript is unchanged. The only thing that differs between the
    /// container's data key and the reader's is <c>kemSecret</c> — so if the combiner ignored it, this
    /// container would decrypt. The payload here is a stream that throws if it is read at all, which turns
    /// "before a single payload byte is read" (<c>docs/format.md</c> §6.2) from a claim into a test.
    /// </remarks>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public async Task TheMLKemSecretContributesToTheDataKey(MLKemParameterSet parameterSet)
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(parameterSet), HybridTestData.Plaintext(8_192),
            Cipher.Aes256Gcm, parameterSet);

        using PoisonedPayloadStream input = new(container[..HybridTestData.HeaderLengthOf(parameterSet)]);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.Service().DecryptAsync(
                input, output, keys.RsaPrivateKeyPem, keys.UnrelatedMLKemPrivateKey(parameterSet),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);
        Assert.Equal(0, output.Length);
    }

    /// <summary>
    /// <b>The RSA secret contributes.</b> A hostile-sender container whose RSAES-OAEP ciphertext unwraps
    /// perfectly to a 32-byte secret, but whose key-confirmation tag was computed under a data key combined
    /// from a <i>different</i> RSA secret — with the transcript, and therefore everything the combiner binds
    /// to, byte-identical between the two.
    /// </summary>
    /// <remarks>
    /// This is the RSA-half analogue of <see cref="TheMLKemSecretContributesToTheDataKey"/>, and it exists
    /// because the obvious test — handing over the wrong RSA private key — proves less than it appears to:
    /// OAEP rejects that key before the combiner runs, so it would pass even if the RSA secret were dropped.
    /// Here nothing rejects anything until the combined key is checked.
    /// </remarks>
    [Fact]
    public async Task TheRsaSecretContributesToTheDataKey()
    {
        byte[] realSecret = FormatTestData.Sequence(0x00, DataEncryptionDefaults.DataKeySizeBytes);
        byte[] otherSecret = FormatTestData.Sequence(0xA0, DataEncryptionDefaults.DataKeySizeBytes);

        // The container transports realSecret...
        byte[] wrapped = HybridTestData.WrapOaep(realSecret, keys.RsaPublicKeyPem);
        (byte[] encapsulation, byte[] kemSecret) =
            HybridTestData.Encapsulate(keys.MLKemPublicKey(Default), Default);

        // ...but its tag is sealed under a data key combined from otherSecret. Same transcript, one secret
        // different.
        byte[] hostileDataKey = HybridTestData.Combine(otherSecret, kemSecret, wrapped, encapsulation);
        byte[] header = await HybridTestData.BuildHeaderAsync(
            Default, wrapped, encapsulation, hostileDataKey);

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.Service().DecryptAsync(
                input, output, keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);

        // The premise: the ciphertext really does unwrap, so nothing before key confirmation could object.
        Assert.Equal(realSecret, HybridTestData.UnwrapOaep(wrapped, keys.RsaPrivateKeyPem));
        Assert.NotEqual(
            hostileDataKey, HybridTestData.Combine(realSecret, kemSecret, wrapped, encapsulation));
    }

    /// <summary>
    /// The same shape once more, with the ML-KEM secret substituted instead — the pair of hostile-sender
    /// containers together show the combiner is not merely a function of <i>one</i> secret and the
    /// transcript.
    /// </summary>
    [Fact]
    public async Task AHeaderSealedUnderAnotherKemSecretIsCaughtByKeyConfirmation()
    {
        byte[] rsaSecret = FormatTestData.Sequence(0x00, DataEncryptionDefaults.DataKeySizeBytes);
        byte[] wrapped = HybridTestData.WrapOaep(rsaSecret, keys.RsaPublicKeyPem);
        (byte[] encapsulation, byte[] kemSecret) =
            HybridTestData.Encapsulate(keys.MLKemPublicKey(Default), Default);

        byte[] otherKemSecret = FormatTestData.Sequence(0x5A, DataEncryptionDefaults.DataKeySizeBytes);
        byte[] header = await HybridTestData.BuildHeaderAsync(
            Default,
            wrapped,
            encapsulation,
            HybridTestData.Combine(rsaSecret, otherKemSecret, wrapped, encapsulation));

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.Service().DecryptAsync(
                input, output, keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);
        Assert.NotEqual(otherKemSecret, kemSecret);
    }

    /// <summary>
    /// <b>Wrong RSA key, right ML-KEM key → refused.</b> The plan's other named case. It fails at the OAEP
    /// unwrap rather than at key confirmation — earlier, and with Enigma.Core's diagnosis inside — which the
    /// assertions state explicitly so the difference from the ML-KEM half is on the record.
    /// </summary>
    [Theory]
    [MemberData(nameof(Ciphers))]
    public async Task TheWrongRsaPrivateKeyIsADecryptionError(Cipher cipher)
    {
        byte[] plaintext = HybridTestData.Plaintext(256);
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), plaintext, cipher, Default);

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.UnrelatedRsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container));

        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
        Assert.Contains("RSA private key", exception.Message);

        // …and the other way round, so neither key pair is special.
        byte[] unrelatedContainer = await HybridTestData.EncryptToBytesAsync(
            keys.UnrelatedRsaPublicKeyPem, keys.MLKemPublicKey(Default), plaintext, cipher, Default);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), unrelatedContainer));
    }

    /// <summary>
    /// Neither half alone opens a container, stated as one test: the right RSA key with the wrong ML-KEM key
    /// fails, the wrong RSA key with the right ML-KEM key fails, and only the pair succeeds.
    /// </summary>
    [Fact]
    public async Task NeitherCredentialAloneOpensAContainer()
    {
        byte[] plaintext = HybridTestData.Plaintext(128);
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.UnrelatedMLKemPrivateKey(Default), container));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.UnrelatedRsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container));

        // Both wrong at once fails too, and it is the RSA unwrap that reports it — that half runs first
        // (docs/format.md §7.2 step 4).
        DataDecryptionException both = await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.UnrelatedRsaPrivateKeyPem, keys.UnrelatedMLKemPrivateKey(Default), container));
        Assert.Contains("RSA private key", both.Message);

        // Only the pair opens it.
        Assert.Equal(
            plaintext,
            await HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container));
    }

    /// <summary>The right pair does reach the payload — the poisoned stream is not why the tests above fail.</summary>
    [Fact]
    public async Task TheRightCredentialPairDoesReachThePayload()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        using PoisonedPayloadStream input = new(container[..HybridTestData.HeaderLengthOf(Default)]);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<IOException>(
            () => HybridTestData.Service().DecryptAsync(
                input, output, keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.True(input.PayloadWasRead);
    }

    // --- The hostile sender's wrapped secret ------------------------------------------------------------

    /// <summary>
    /// A wrapped secret that unwraps to something that is not 32 bytes is a format error, caught before the
    /// combiner runs. Only a sender can produce this — it needs the recipient's public key — and without the
    /// length check the short "secret" would reach the combiner as an HMAC key of the wrong size.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public async Task AWrappedSecretThatIsNot32BytesIsAFormatError(int wrappedLength)
    {
        byte[] hostileSecret = FormatTestData.Sequence(0x70, wrappedLength);
        byte[] wrapped = HybridTestData.WrapOaep(hostileSecret, keys.RsaPublicKeyPem);
        (byte[] encapsulation, byte[] kemSecret) =
            HybridTestData.Encapsulate(keys.MLKemPublicKey(Default), Default);

        // The tag is beside the point: the length check runs before the combiner and before confirmation.
        byte[] header = await HybridTestData.BuildHeaderAsync(
            Default, wrapped, encapsulation,
            HybridTestData.Combine(
                FormatTestData.DataKey(), kemSecret, wrapped, encapsulation));

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataEncryptionFormatException exception = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.Service().DecryptAsync(
                input, output, keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default),
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains($"{wrappedLength} bytes", exception.Message);
        Assert.Contains("0x05", exception.Message);
        Assert.False(input.PayloadWasRead);
    }
}
