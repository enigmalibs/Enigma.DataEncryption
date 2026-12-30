using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Damaged hybrid containers: an edited payload, an edited header byte, another method's container, and every
/// truncation. Each one is rejected.
/// </summary>
/// <param name="keys">The shared key material.</param>
[Collection(HybridKeyCollection.Name)]
public sealed class HybridTamperingTests(HybridKeyFixture keys)
{
    private const MLKemParameterSet Default = MLKemParameterSet.MLKem1024;
    private const int DefaultN = HybridTestData.WrappedSecretLength2048;
    private const int DefaultM = MLKemTestData.EncapsulationLength1024;

    /// <summary>All four ciphers.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<Cipher> Ciphers() => [.. HybridTestData.AllCiphers];

    /// <summary>The three parameter sets.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<MLKemParameterSet> ParameterSets() => [.. HybridKeyFixture.AllParameterSets];

    /// <summary>
    /// Every named field of the hybrid header, by offset, for RSA-2048 and ML-KEM-1024 — so <c>N</c> = 256
    /// and <c>M</c> = 1,568.
    /// </summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<string, int> HeaderFields() => new()
    {
        { "magic byte 0", 0 },
        { "magic byte 1", 1 },
        { "method", 2 },
        { "format version", 3 },
        { "cipher", 4 },
        { "parameter set", 5 },
        { "nonce (first byte)", 6 },
        { "nonce (last byte)", 17 },
        { "wrapped-secret length (first byte)", 18 },
        { "wrapped-secret length (last byte)", 21 },
        { "wrapped secret (first byte)", 22 },
        { "wrapped secret (middle byte)", 22 + (DefaultN / 2) },
        { "wrapped secret (last byte)", 22 + DefaultN - 1 },
        { "encapsulation length (first byte)", 22 + DefaultN },
        { "encapsulation length (last byte)", 25 + DefaultN },
        { "encapsulation (first byte)", 26 + DefaultN },
        { "encapsulation (middle byte)", 26 + DefaultN + (DefaultM / 2) },
        { "encapsulation (last byte)", 26 + DefaultN + DefaultM - 1 },
        { "key-confirmation tag (first byte)", 26 + DefaultN + DefaultM },
        { "key-confirmation tag (last byte)", HybridTestData.HeaderLength(DefaultN, DefaultM) - 1 },
    };

    // --- A tampered payload -----------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(Ciphers))]
    public async Task AFlippedPayloadBitIsADecryptionError(Cipher cipher)
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(256), cipher,
            Default);

        byte[] tampered = FormatTestData.WithFlippedBit(
            container, HybridTestData.HeaderLengthOf(Default) * 8);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), tampered));
    }

    /// <summary>Anywhere in the payload, including the GCM tag that closes it.</summary>
    [Fact]
    public async Task AFlippedBitAnywhereInThePayloadIsADecryptionError()
    {
        int headerLength = HybridTestData.HeaderLengthOf(Default);
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(200),
            Cipher.Aes256Gcm, Default);

        foreach (int offset in new[]
                 {
                     headerLength,            // first ciphertext byte
                     headerLength + 100,      // the middle of the ciphertext
                     container.Length - 17,   // last ciphertext byte
                     container.Length - 16,   // first byte of the GCM tag
                     container.Length - 1,    // last byte of the GCM tag
                 })
        {
            byte[] tampered = FormatTestData.WithFlippedBit(container, offset * 8);

            await Assert.ThrowsAsync<DataDecryptionException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), tampered));
        }
    }

    [Fact]
    public async Task ATruncatedOrExtendedPayloadIsADecryptionError()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(200),
            Cipher.Aes256Gcm, Default);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container[..^8]));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default),
                container[..HybridTestData.HeaderLengthOf(Default)]));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), [.. container, 0x00]));
    }

    // --- An edited header -------------------------------------------------------------------------------

    /// <summary>
    /// Every named field of the header, edited in turn. The outcome is always one of the two documented
    /// exceptions: <see cref="DataEncryptionFormatException"/> where the edit makes the header structurally
    /// invalid, <see cref="DataDecryptionException"/> where it stays parseable and the OAEP unwrap, the
    /// decapsulation, the key-confirmation tag or the GCM AAD catches it.
    /// </summary>
    [Theory]
    [MemberData(nameof(HeaderFields))]
    public async Task EditingAnyHeaderFieldIsDetected(string field, int offset)
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(128),
            Cipher.Aes256Gcm, Default);
        byte[] edited = FormatTestData.WithFlippedBit(container, offset * 8);

        DataEncryptionException exception = await Assert.ThrowsAnyAsync<DataEncryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), edited));

        Assert.True(
            exception is DataEncryptionFormatException or DataDecryptionException,
            $"Editing the {field} at offset {offset} raised {exception.GetType().Name}.");
    }

    /// <summary>
    /// And every byte of the header, not only the fields a hand-written list happens to name. ML-KEM-512 is
    /// used so the sweep is 1,066 cases rather than 1,866 — the shape is identical, only <c>M</c> differs.
    /// </summary>
    [Fact]
    public async Task EditingAnyHeaderByteIsDetected()
    {
        const MLKemParameterSet parameterSet = MLKemParameterSet.MLKem512;
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(parameterSet), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, parameterSet);

        await CorruptionSweep.AssertEveryCandidateIsRejectedAsync(
            CorruptionSweep.HeaderEdits(container, HybridTestData.HeaderLengthOf(parameterSet)),
            edited => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(parameterSet), edited));
    }

    /// <summary>The structural fields are format errors specifically, not merely "some" error.</summary>
    [Fact]
    public async Task EditingTheMagicOrTheVersionIsAFormatError()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        foreach (int offset in new[] { 0, 1, 3 })
        {
            byte[] edited = FormatTestData.WithFlippedBit(container, offset * 8);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), edited));
        }
    }

    /// <summary>
    /// Editing the cipher byte to <b>another valid cipher</b>: the header still parses and both ciphertexts
    /// are intact, so what catches it is the key-confirmation tag — the header is covered by it (§6).
    /// </summary>
    [Fact]
    public async Task EditingTheCipherByteToAnotherValidCipherIsADecryptionError()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        byte[] edited = FormatTestData.WithByteAt(container, 4, (byte)Cipher.Serpent256Gcm);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), edited));
    }

    [Fact]
    public async Task EditingTheCipherByteToAnUndefinedValueIsAFormatError()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        foreach (byte cipherByte in new byte[] { 0x00, 0x05, 0xFF })
        {
            byte[] edited = FormatTestData.WithByteAt(container, 4, cipherByte);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), edited));
        }
    }

    // --- The parameter-set byte -------------------------------------------------------------------------

    /// <summary>
    /// An undefined parameter-set byte is a format error raised <b>before either private key is touched</b>,
    /// which the poisoned factories prove. <c>0x00</c> matters most: the wire encoding is 1-based precisely
    /// so a zero-filled header cannot parse (§3.4).
    /// </summary>
    [Theory]
    [InlineData((byte)0x00)]
    [InlineData((byte)0x04)]
    [InlineData((byte)0x05)]
    [InlineData((byte)0x7F)]
    [InlineData((byte)0xFF)]
    public async Task AnUndefinedParameterSetByteIsAFormatErrorWithNoKeyWork(byte parameterSetByte)
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);
        byte[] edited = FormatTestData.WithByteAt(
            container, HybridTestData.ParameterSetOffset, parameterSetByte);

        DataEncryptionFormatException exception = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem,
                keys.MLKemPrivateKey(Default),
                edited,
                service: HybridTestData.Service(
                    publicKeyServiceFactory: new PoisonedPublicKeyServiceFactory(),
                    mlKemServiceFactory: new PoisonedMLKemServiceFactory())));

        Assert.Contains("parameter-set byte", exception.Message);
    }

    /// <summary>
    /// The parameter-set byte edited to a <b>different valid value</b>. As for method <c>0x04</c>, the
    /// header still parses and both length fields still pass their bounds check — but the reader then builds
    /// a KEM for the parameter set the byte now claims and hands it a ciphertext and a key sized for the real
    /// one, so decapsulation cannot succeed. The RSA unwrap happens first and succeeds, so the failure is
    /// demonstrably the ML-KEM half's.
    /// </summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public async Task EditingTheParameterSetByteToAnotherValidValueIsADecryptionError(
        MLKemParameterSet written)
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(written), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, written);

        foreach (MLKemParameterSet claimed in HybridKeyFixture.AllParameterSets)
        {
            if (claimed == written)
            {
                continue;
            }

            byte[] edited = FormatTestData.WithByteAt(
                container, HybridTestData.ParameterSetOffset, MLKemTestData.WireByteOf(claimed));

            DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(written), edited));

            Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
            Assert.Contains("ML-KEM private key", exception.Message);
        }
    }

    // --- Method and stream shape ------------------------------------------------------------------------

    /// <summary>
    /// Handing another method's container to the hybrid service is a format error, not a misparse — and the
    /// reverse holds too. The ML-KEM case is the pointed one: a hybrid header and an ML-KEM header agree on
    /// their first 18 bytes but for the method byte, so only that byte separates them.
    /// </summary>
    [Fact]
    public async Task AnotherMethodsContainerIsAFormatError()
    {
        byte[] plaintext = HybridTestData.Plaintext(64);
        byte[] hybridContainer = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default);
        byte[] mlKemContainer = await MLKemTestData.EncryptToBytesAsync(
            keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default);
        byte[] rsaContainer = await RsaTestData.EncryptToBytesAsync(keys.RsaPublicKeyPem, plaintext);

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), mlKemContainer));

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), rsaContainer));

        // And the two single-primitive services refuse the hybrid container.
        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => MLKemTestData.DecryptToBytesAsync(keys.MLKemPrivateKey(Default), hybridContainer));

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.RsaPrivateKeyPem, hybridContainer));
    }

    [Fact]
    public async Task AnEmptyOrTinyStreamIsAFormatError()
    {
        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), []));

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), [0xEC]));
    }

    /// <summary>A header cut short anywhere is a format error, at every offset.</summary>
    [Fact]
    public async Task ATruncatedHeaderIsAFormatErrorAtEveryOffset()
    {
        const MLKemParameterSet parameterSet = MLKemParameterSet.MLKem512;
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(parameterSet), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, parameterSet);

        for (int length = 0; length < HybridTestData.HeaderLengthOf(parameterSet); length++)
        {
            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(parameterSet), container[..length]));
        }
    }

    // --- The whole container ----------------------------------------------------------------------------

    /// <summary>
    /// Every damaged copy of a container is rejected, and never with an exception type the contract does not
    /// name: no <see cref="NullReferenceException"/>, no indexing failure, no unwrapped
    /// Enigma.Core exception.
    /// </summary>
    /// <remarks>
    /// The systematic sweep across all five methods lives in <see cref="MalformedContainerSweepTests"/>;
    /// this is the hybrid slice of it, kept here so a regression is caught in the suite that owns the
    /// method. Both credentials are valid throughout, so only container errors are admissible.
    /// </remarks>
    [Fact]
    public async Task EveryCorruptionIsRejectedWithADocumentedException()
    {
        const MLKemParameterSet parameterSet = MLKemParameterSet.MLKem512;
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(parameterSet), HybridTestData.Plaintext(32),
            Cipher.Aes256Gcm, parameterSet);

        await CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(
            container,
            candidate => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(parameterSet), candidate));
    }
}
