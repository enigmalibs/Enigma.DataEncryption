using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.PublicKey;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The RSA method given a key that does not open the container, or that it cannot use at all.
/// </summary>
/// <remarks>
/// <para>
/// A wrong private key fails <b>before a single payload byte is read</b>, proved with a payload stream that throws
/// if touched.
/// </para>
/// <para>
/// The other theme is the <b>credential-supply versus file-content</b> split of <c>docs/format.md</c> §9: a PEM
/// that cannot be parsed keeps its own exception and is never reshaped into a container error, while an OAEP
/// failure — which is all Enigma.Core gives us for a wrong key <i>and</i> for an undecryptable PEM alike —
/// becomes <see cref="DataDecryptionException"/> with the original kept as the inner exception.
/// </para>
/// </remarks>
/// <param name="keys">The shared key material.</param>
[Collection(RsaKeyCollection.Name)]
public sealed class RsaCredentialFailureTests(RsaKeyFixture keys)
{
    /// <summary>All four ciphers.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<Cipher> Ciphers() => [.. RsaTestData.AllCiphers];

    // --- The wrong private key --------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(Ciphers))]
    public async Task TheWrongPrivateKeyIsADecryptionError(Cipher cipher)
    {
        byte[] plaintext = RsaTestData.Plaintext(256);
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, plaintext, cipher);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.UnrelatedPrivateKeyPem, container));

        // …and the other way round, so neither key is special.
        byte[] unrelatedContainer = await RsaTestData.EncryptToBytesAsync(
            keys.UnrelatedPublicKeyPem, plaintext, cipher);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, unrelatedContainer));
    }

    /// <summary>
    /// <b>The headline assertion of this phase.</b> A wrong private key is rejected while the container's
    /// payload is still untouched — the OAEP unwrap fails on the header's wrapped key alone. The payload
    /// here is a stream that throws if it is read at all, which turns "before a single payload byte is
    /// read" from a claim into a test.
    /// </summary>
    [Fact]
    public async Task TheWrongPrivateKeyFailsBeforeThePayloadIsRead()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(4_096));

        using PoisonedPayloadStream input = new(container[..RsaTestData.HeaderLength2048]);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.Service().DecryptAsync(
                input, output, keys.UnrelatedPrivateKeyPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.False(input.PayloadWasRead);
        Assert.Equal(0, output.Length);
    }

    /// <summary>The right key, by contrast, does read the payload — the stream double is not the reason above.</summary>
    [Fact]
    public async Task TheRightPrivateKeyDoesReachThePayload()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        using PoisonedPayloadStream input = new(container[..RsaTestData.HeaderLength2048]);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<IOException>(
            () => RsaTestData.Service().DecryptAsync(
                input, output, keys.PrivateKeyPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.True(input.PayloadWasRead);
    }

    /// <summary>A private key of a different size is wrong in a different way, and lands in the same place.</summary>
    [Fact]
    public async Task APrivateKeyOfADifferentSizeIsADecryptionError()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem3072, container));

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem4096, container));
    }

    /// <summary>
    /// The key-confirmation tag is the backstop for the case OAEP cannot catch: a wrapped key that
    /// legitimately unwraps to 32 bytes of the <i>wrong</i> data key. A hostile sender holding the
    /// recipient's public key can build exactly that, so it is built here.
    /// </summary>
    [Fact]
    public async Task AWrappedKeyHoldingTheWrongDataKeyIsCaughtByKeyConfirmation()
    {
        // The wrapped key really does hold 32 bytes, and the tag really was computed under them — but the
        // tag in the header is the one the *real* data key would produce, so the two disagree.
        byte[] hostileKey = FormatTestData.Sequence(0xA0, DataEncryptionDefaults.DataKeySizeBytes);
        byte[] header = await RsaTestData.BuildHeaderAsync(
            RsaTestData.WrapOaep(hostileKey, keys.PublicKeyPem), FormatTestData.DataKey());

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataDecryptionException exception = await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.Service().DecryptAsync(
                input, output, keys.PrivateKeyPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("key-confirmation tag", exception.Message);
        Assert.False(input.PayloadWasRead);
    }

    /// <summary>
    /// And the case OAEP cannot catch either: a wrapped key that unwraps to something that is not
    /// 32 bytes long. Only a sender can produce this — it needs the recipient's public key — and without an
    /// explicit length check the short "data key" would reach the block cipher and surface as an unwrapped
    /// Enigma.Core exception.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public async Task AWrappedKeyThatDoesNotHoldA32ByteDataKeyIsAFormatError(int wrappedLength)
    {
        // The tag is computed under the real data key, which is beside the point: the length check runs
        // before key confirmation, so whatever the tag says cannot be what rejects this container.
        byte[] hostileKey = FormatTestData.Sequence(0x70, wrappedLength);
        byte[] header = await RsaTestData.BuildHeaderAsync(
            RsaTestData.WrapOaep(hostileKey, keys.PublicKeyPem), FormatTestData.DataKey());

        using PoisonedPayloadStream input = new(header);
        using MemoryStream output = new();

        DataEncryptionFormatException exception = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.Service().DecryptAsync(
                input, output, keys.PrivateKeyPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains($"{wrappedLength} bytes", exception.Message);
        Assert.Contains("0x03", exception.Message);
        Assert.False(input.PayloadWasRead);
    }

    // --- The credential itself --------------------------------------------------------------------------

    /// <summary>
    /// An encrypted PEM opened with the wrong passphrase, or with none at all, is a decryption error whose
    /// inner exception carries Enigma.Core's own diagnosis.
    /// </summary>
    /// <remarks>
    /// This is the amended row of <c>docs/format.md</c> §9. Enigma.Core reports a wrong key and an
    /// undecryptable PEM as the same <see cref="CryptographicException"/> from the same call, so they are
    /// not separable without matching on message text; both are wrapped, and the specific cause stays
    /// readable through <see cref="Exception.InnerException"/>.
    /// </remarks>
    [Fact]
    public async Task AnUndecryptablePrivateKeyPemIsADecryptionErrorWithTheCauseInside()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(
            keys.EncryptedPemPublicKeyPem, RsaTestData.Plaintext(64));

        DataDecryptionException wrongPassphrase = await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(
                keys.EncryptedPrivateKeyPem, container, "not-the-passphrase".ToCharArray()));
        Assert.IsAssignableFrom<CryptographicException>(wrongPassphrase.InnerException);

        DataDecryptionException noPassphrase = await Assert.ThrowsAsync<DataDecryptionException>(
            () => RsaTestData.DecryptToBytesAsync(keys.EncryptedPrivateKeyPem, container));
        Assert.IsAssignableFrom<CryptographicException>(noPassphrase.InnerException);
    }

    /// <summary>
    /// A PEM that cannot be <b>parsed</b> keeps its own identity: it is a credential-supply problem, not a
    /// statement about the container, so Enigma.Core's exception propagates untouched and is never reshaped
    /// into a <see cref="DataEncryptionException"/> (<c>docs/format.md</c> §9).
    /// </summary>
    [Fact]
    public async Task AnUnparseablePrivateKeyPemPropagatesUnwrapped()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        // Base64 that is not Base64. Enigma.Core reports it as an ArgumentException with the decoder's
        // FormatException nested below (1.0.0 let that one escape raw). §9 permits both; this pins which.
        ArgumentException malformed = await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.DecryptToBytesAsync(RsaTestData.MalformedPem, container));

        Assert.Equal("privateKeyPem", malformed.ParamName);
        Assert.NotNull(RsaTestData.FirstFormatException(malformed));

        // Text that is not a PEM, and a PEM that holds the wrong kind of key.
        foreach (string pem in new[] { RsaTestData.NotAPem, keys.PublicKeyPem })
        {
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                () => RsaTestData.DecryptToBytesAsync(pem, container));

            Assert.Equal("privateKeyPem", exception.ParamName);
        }
    }

    /// <summary>The same distinction on the way out: an unusable public key never becomes a container error.</summary>
    [Fact]
    public async Task AnUnusablePublicKeyPemPropagatesUnwrapped()
    {
        byte[] plaintext = RsaTestData.Plaintext(64);

        // As above: an ArgumentException, with the decoder's FormatException nested below.
        ArgumentException malformed = await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.EncryptToBytesAsync(
                "-----BEGIN PUBLIC KEY-----\nnot base64!!\n-----END PUBLIC KEY-----\n", plaintext));

        Assert.Equal("publicKeyPem", malformed.ParamName);
        Assert.NotNull(RsaTestData.FirstFormatException(malformed));

        // A private-key PEM where a public one belongs, and whitespace that our own emptiness check lets
        // through — both are Enigma.Core's to reject.
        foreach (string pem in new[] { keys.PrivateKeyPem, "   " })
        {
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                () => RsaTestData.EncryptToBytesAsync(pem, plaintext));

            Assert.Equal("publicKeyPem", exception.ParamName);
        }
    }

    /// <summary>An unusable public key leaves the output stream untouched — the wrap precedes every write.</summary>
    [Fact]
    public async Task AnUnusablePublicKeyPemWritesNothing()
    {
        using MemoryStream input = new(RsaTestData.Plaintext(64), writable: false);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.Service().EncryptAsync(
                input, output, Cipher.Aes256Gcm, RsaTestData.NotAPem,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Equal(0, output.Length);
    }

    // --- A public key too small for the selected hash ---------------------------------------------------

    /// <summary>
    /// A modulus too small to wrap 32 bytes under the selected hash is the caller's public key being
    /// unusable, so it is an <see cref="ArgumentException"/> on <c>publicKeyPem</c> with Enigma.Core's
    /// <see cref="CryptographicException"/> preserved inside — the new row of <c>docs/format.md</c> §9.
    /// RSA-1024 is 128 bytes, and SHA-384 needs 130.
    /// </summary>
    [Theory]
    [InlineData(RsaOaepHash.Sha384)]
    [InlineData(RsaOaepHash.Sha512)]
    public async Task ATooSmallPublicKeyIsAnArgumentErrorOnThePublicKey(RsaOaepHash oaepHash)
    {
        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.EncryptToBytesAsync(
                keys.PublicKeyPem1024, RsaTestData.Plaintext(64), oaepHash: oaepHash));

        Assert.Equal("publicKeyPem", exception.ParamName);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    /// <summary>
    /// <b>The same gap under the default hash.</b> This was reachable before the hash became selectable —
    /// SHA-256 needs a 98-byte modulus, so a 512-bit key already failed — and Enigma.Core's exception
    /// escaped unwrapped and undocumented. The row covers it now, so it is asserted here too.
    /// </summary>
    [Fact]
    public async Task ATooSmallPublicKeyIsAnArgumentErrorUnderTheDefaultHashToo()
    {
        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem512, RsaTestData.Plaintext(64)));

        Assert.Equal("publicKeyPem", exception.ParamName);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    /// <summary>
    /// RSA-1024 still works under SHA-256, which is what makes the two tests above about the hash rather
    /// than about the key being rejected outright.
    /// </summary>
    [Fact]
    public async Task RsaTenTwentyFourStillWorksUnderTheDefaultHash()
    {
        byte[] plaintext = RsaTestData.Plaintext(64);

        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem1024, plaintext);

        Assert.Equal(RsaTestData.HeaderLength(128) + plaintext.Length + 16, container.Length);
        Assert.Equal(plaintext, await RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem1024, container));
    }

    /// <summary>A rejected wrap leaves the output stream untouched — the wrap precedes every write.</summary>
    [Fact]
    public async Task ATooSmallPublicKeyWritesNothing()
    {
        using MemoryStream input = new(RsaTestData.Plaintext(64), writable: false);
        using MemoryStream output = new();

        await Assert.ThrowsAsync<ArgumentException>(
            () => RsaTestData.Service().EncryptAsync(
                input, output, Cipher.Aes256Gcm, keys.PublicKeyPem1024, RsaOaepHash.Sha512,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.Equal(0, output.Length);
    }

    /// <summary>
    /// Handing another method's container to the RSA service is a format error, not a misparse — each
    /// service reads only its own method byte (<c>docs/format.md</c> §2.2) — and the same holds in reverse.
    /// </summary>
    [Fact]
    public async Task AnotherMethodsContainerIsAFormatError()
    {
        byte[] plaintext = RsaTestData.Plaintext(64);
        byte[] rsaContainer = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, plaintext);
        byte[] pbkdf2Container = await PasswordTestData.EncryptToBytesAsync(
            PasswordServiceAdapter.Create(PasswordMethod.Pbkdf2), plaintext);

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, pbkdf2Container));

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => PasswordTestData.DecryptToBytesAsync(
                PasswordServiceAdapter.Create(PasswordMethod.Pbkdf2), rsaContainer));
    }

    [Fact]
    public async Task AnEmptyOrTinyStreamIsAFormatError()
    {
        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, []));

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, [0xEC]));
    }

    /// <summary>A header cut short anywhere is a format error, at every offset.</summary>
    [Fact]
    public async Task ATruncatedHeaderIsAFormatErrorAtEveryOffset()
    {
        byte[] container = await RsaTestData.EncryptToBytesAsync(keys.PublicKeyPem, RsaTestData.Plaintext(64));

        for (int length = 0; length < RsaTestData.HeaderLength2048; length++)
        {
            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => RsaTestData.DecryptToBytesAsync(keys.PrivateKeyPem, container[..length]));
        }
    }
}
