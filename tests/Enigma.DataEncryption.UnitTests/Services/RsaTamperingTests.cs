using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.PublicKey;
using Enigma.DataEncryption.Internal;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Damaged RSA containers: an edited payload, an edited header byte, another OAEP hash, a wrapped-key length out
/// of bounds, and every truncation. Each one is rejected.
/// </summary>
/// <remarks>
/// An out-of-bounds wrapped-key length fails <b>before the private key is touched</b>, proved with an RSA factory
/// that throws if used.
/// </remarks>
/// <param name="keys">The shared key material.</param>
[Collection(RsaKeyCollection.Name)]
public sealed class RsaTamperingTests(RsaKeyFixture keys)
{
    /// <summary>All four ciphers.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<Cipher> Ciphers() => [.. RsaTestData.AllCiphers];

    /// <summary>Every named field of the RSA header, by offset (RSA-2048, so <c>N</c> = 256).</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<string, int> HeaderFields() => new()
    {
        { "magic byte 0", 0 },
        { "magic byte 1", 1 },
        { "method", 2 },
        { "format version", 3 },
        { "cipher", 4 },
        { "OAEP hash", 5 },
        { "nonce (first byte)", 6 },
        { "nonce (last byte)", 17 },
        { "wrapped-key length (first byte)", 18 },
        { "wrapped-key length (last byte)", 21 },
        { "wrapped key (first byte)", 22 },
        { "wrapped key (middle byte)", 22 + (RsaTestData.WrappedKeyLength2048 / 2) },
        { "wrapped key (last byte)", 22 + RsaTestData.WrappedKeyLength2048 - 1 },
        { "key-confirmation tag (first byte)", 22 + RsaTestData.WrappedKeyLength2048 },
        { "key-confirmation tag (last byte)", RsaTestData.HeaderLength2048 - 1 },
    };

    // --- A tampered payload -----------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(Ciphers))]
    public async Task AFlippedPayloadBitIsADecryptionError(Cipher cipher)
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(
            keys.PublicKeyPem, RsaTestData.Plaintext(256), cipher);

        byte[] tampered = FormatTestData.WithFlippedBit(container, RsaTestData.HeaderLength2048 * 8);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, tampered));
    }

    /// <summary>Anywhere in the payload, including the GCM tag that closes it.</summary>
    [Fact]
    public async Task AFlippedBitAnywhereInThePayloadIsADecryptionError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(200));

        foreach (int offset in new[]
                 {
                     RsaTestData.HeaderLength2048,        // first ciphertext byte
                     RsaTestData.HeaderLength2048 + 100,  // the middle of the ciphertext
                     container.Length - 17,               // last ciphertext byte
                     container.Length - 16,               // first byte of the GCM tag
                     container.Length - 1,                // last byte of the GCM tag
                 })
        {
            byte[] tampered = FormatTestData.WithFlippedBit(container, offset * 8);

            await Assert.ThrowsAsync<DataDecryptionException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, tampered));
        }
    }

    [Fact]
    public async Task ATruncatedOrExtendedPayloadIsADecryptionError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(200));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, container[..^8]));

        // The payload removed entirely: the GCM tag is gone, so authentication cannot succeed.
        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, container[..RsaTestData.HeaderLength2048]));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, [.. container, 0x00]));
    }

    // --- An edited header -------------------------------------------------------------------------------

    /// <summary>
    /// Every named field of the header, edited in turn. The outcome is always one of the two documented
    /// exceptions: <see cref="DataEncryptionFormatException"/> where the edit makes the header structurally
    /// invalid, <see cref="DataDecryptionException"/> where it stays parseable and the OAEP unwrap, the
    /// key-confirmation tag or the GCM AAD catches it.
    /// </summary>
    [Theory]
    [MemberData(nameof(HeaderFields))]
    public async Task EditingAnyHeaderFieldIsDetected(string field, int offset)
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(128));
        byte[] edited = FormatTestData.WithFlippedBit(container, offset * 8);

        DataEncryptionException exception = await Assert.ThrowsAnyAsync<DataEncryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));

        Assert.True(
            exception is DataEncryptionFormatException or DataDecryptionException,
            $"Editing the {field} at offset {offset} raised {exception.GetType().Name}.");
    }

    /// <summary>And every byte of the header, not only the fields a hand-written list happens to name.</summary>
    [Fact]
    public async Task EditingAnyHeaderByteIsDetected()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        await CorruptionSweep.AssertEveryCandidateIsRejectedAsync(
            CorruptionSweep.HeaderEdits(container, RsaTestData.HeaderLength2048),
            edited => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
    }

    /// <summary>The structural fields are format errors specifically, not merely "some" error.</summary>
    [Fact]
    public async Task EditingTheMagicOrTheVersionIsAFormatError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        foreach (int offset in new[] { 0, 1, 3 })
        {
            byte[] edited = FormatTestData.WithFlippedBit(container, offset * 8);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
        }
    }

    /// <summary>
    /// Editing the cipher byte to <b>another valid cipher</b> is the interesting case: the header still
    /// parses and the wrapped key is intact, so what catches it is the key-confirmation tag — the header is
    /// covered by it (§6).
    /// </summary>
    [Fact]
    public async Task EditingTheCipherByteToAnotherValidCipherIsADecryptionError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(
            keys.PublicKeyPem, RsaTestData.Plaintext(64), Cipher.Aes256Gcm);

        byte[] edited = FormatTestData.WithByteAt(container, 4, (byte)Cipher.Serpent256Gcm);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
    }

    [Fact]
    public async Task EditingTheCipherByteToAnUndefinedValueIsAFormatError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        foreach (byte cipherByte in new byte[] { 0x00, 0x05, 0xFF })
        {
            byte[] edited = FormatTestData.WithByteAt(container, 4, cipherByte);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
        }
    }

    // --- An edited OAEP-hash byte -----------------------------------------------------------------------

    /// <summary>
    /// Editing the hash byte to <b>another accepted hash</b> needs no rule of its own
    /// (<c>docs/format.md</c> §3.3): the reader uses the byte to choose the unwrap, so a wrong value makes
    /// OAEP fail, and §9 already maps that to <see cref="DataDecryptionException"/> with the cause inside.
    /// That is asserted here rather than special-cased in the reader.
    /// </summary>
    [Theory]
    [MemberData(nameof(OaepHashEdits))]
    public async Task EditingTheHashByteToAnotherAcceptedHashIsADecryptionError(
        RsaOaepHash written,
        byte editedTo)
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(
            keys.PublicKeyPem, RsaTestData.Plaintext(128), oaepHash: written);

        byte[] edited = FormatTestData.WithByteAt(container, RsaTestData.OaepHashOffset, editedTo);

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));

        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    /// <summary>Each accepted hash paired with each of the other two accepted wire bytes.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<RsaOaepHash, byte> OaepHashEdits() => new()
    {
        { RsaOaepHash.Sha256, 0x03 },
        { RsaOaepHash.Sha256, 0x04 },
        { RsaOaepHash.Sha384, 0x02 },
        { RsaOaepHash.Sha384, 0x04 },
        { RsaOaepHash.Sha512, 0x02 },
        { RsaOaepHash.Sha512, 0x03 },
    };

    /// <summary>
    /// Editing it to <c>0x00</c>, the reserved SHA-1 byte, or anything undefined is a format error — the
    /// reader rejects the value before it reaches any key operation.
    /// </summary>
    [Theory]
    [InlineData(0x00)]
    [InlineData(0x01)]
    [InlineData(0x05)]
    [InlineData(0x7F)]
    [InlineData(0xFF)]
    public async Task EditingTheHashByteToAnInvalidValueIsAFormatError(byte hashByte)
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(128));
        byte[] edited = FormatTestData.WithByteAt(container, RsaTestData.OaepHashOffset, hashByte);

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
    }

    /// <summary>
    /// An invalid hash byte is rejected before a payload byte is read, like every other structural field —
    /// so the reserved SHA-1 byte costs a reader nothing.
    /// </summary>
    [Fact]
    public async Task AnInvalidHashByteIsRejectedBeforeThePayloadIsRead()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(4_096));
        byte[] header = FormatTestData.WithByteAt(
            container[..RsaTestData.HeaderLength2048], RsaTestData.OaepHashOffset, RsaOaepHashWire.Sha1Byte);

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.Service().DecryptAsync(
                input, output, keys.PrivateKeyPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.False(input.PayloadWasRead);
        Assert.Equal(0, output.Length);
    }

    // --- The wrapped-key length field -------------------------------------------------------------------

    /// <summary>
    /// The length field at one over its cap, at zero, negative, and at both extremes of
    /// <see cref="int"/> — rejected as a format error, and <b>with no private-key operation attempted</b>:
    /// the service is wired with an RSA factory that throws if it is ever reached.
    /// </summary>
    /// <remarks>
    /// This is what the limits are for (<c>docs/format.md</c> §8). <see cref="int.MaxValue"/> is the pointed
    /// case — a claim of 2 GiB, which must cost a comparison to reject rather than an allocation to
    /// survive.
    /// </remarks>
    [Fact]
    public async Task AWrappedKeyLengthOutOfBoundsIsAFormatErrorWithNoUnwrap()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));
        RsaDataEncryptionService reader = RsaTestData.Service(
            publicKeyServiceFactory: new PoisonedPublicKeyServiceFactory());

        foreach (int value in new[]
                 {
                     DataEncryptionLimits.Default.MaxWrappedKeyLength + 1, 0, -1, int.MinValue, int.MaxValue,
                 })
        {
            byte[] edited = FormatTestData.WithInt32At(container, RsaTestData.WrappedKeyLengthOffset, value);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited, service: reader));
        }
    }

    /// <summary>A zero-length wrapped key is named by the field name that rejected it.</summary>
    [Fact]
    public async Task AZeroWrappedKeyLengthNamesTheField()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));
        byte[] edited = FormatTestData.WithInt32At(container, RsaTestData.WrappedKeyLengthOffset, 0);

        DataEncryptionFormatException exception = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));

        Assert.Contains("RSA wrapped-key length", exception.Message);
    }

    /// <summary>
    /// A length that is within the cap but longer than the stream can satisfy: the stream ends inside the
    /// header, which is a format error too.
    /// </summary>
    [Fact]
    public async Task AWrappedKeyLengthBeyondTheEndOfTheStreamIsAFormatError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        foreach (int value in new[] { 1_024, DataEncryptionLimits.Default.MaxWrappedKeyLength })
        {
            byte[] edited = FormatTestData.WithInt32At(container, RsaTestData.WrappedKeyLengthOffset, value);

            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, edited));
        }
    }

    /// <summary>
    /// Tightened limits are honoured: a container written with a legal wrapped-key length is refused by a
    /// reader whose bound is stricter than the header's value — and refused before the private key is used.
    /// </summary>
    [Fact]
    public async Task TightenedLimitsRejectAnOtherwiseValidHeader()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));
        DataEncryptionLimits strict = new() { MaxWrappedKeyLength = RsaTestData.WrappedKeyLength2048 - 1 };

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(
                keys.PrivateKeyPem,
                container,
                limits: strict,
                service: RsaTestData.Service(publicKeyServiceFactory: new PoisonedPublicKeyServiceFactory())));
    }

    /// <summary>A limit exactly at the wrapped-key length is legal — the cap includes its own value.</summary>
    [Fact]
    public async Task ALimitExactlyAtTheWrappedKeyLengthIsAccepted()
    {
        byte[] plaintext = RsaTestData.Plaintext(64);
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, plaintext);
        DataEncryptionLimits atCap = new() { MaxWrappedKeyLength = RsaTestData.WrappedKeyLength2048 };

        Assert.Equal(
            plaintext,
            await RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, container, limits: atCap));
    }

    /// <summary>And the default limits accept what the service itself writes, at every key size.</summary>
    [Fact]
    public async Task TheDefaultLimitsAcceptTheServicesOwnOutput()
    {
        byte[] plaintext = RsaTestData.Plaintext(64);

        foreach ((string publicKeyPem, string privateKeyPem) in new[]
                 {
                     (keys.PublicKeyPem, keys.PrivateKeyPem),
                     (keys.PublicKeyPem3072, keys.PrivateKeyPem3072),
                     (keys.PublicKeyPem4096, keys.PrivateKeyPem4096),
                 })
        {
            byte[] container = await RsaTestData.EncryptToBytesAsync(publicKeyPem, plaintext);

            Assert.Equal(
                plaintext,
                await RsaTestData.DecryptToBytesAsync(
                    privateKeyPem, container, limits: DataEncryptionLimits.Default));
        }
    }

    /// <summary>
    /// Every damaged copy of a container is rejected, and never with an exception type the contract does not
    /// name: no <see cref="NullReferenceException"/>, no indexing failure, no unwrapped
    /// Enigma.Core exception.
    /// </summary>
    /// <remarks>
    /// The systematic sweep across all methods lives in <see cref="MalformedContainerSweepTests"/>; this is the
    /// RSA slice of it, kept here so a regression is caught in the suite that owns the method. The credential is
    /// valid throughout, so only container errors are admissible.
    /// </remarks>
    [Fact]
    public async Task EveryCorruptionIsRejectedWithADocumentedException()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(32));

        await CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(
            container,
            candidate => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, candidate));
    }
}
