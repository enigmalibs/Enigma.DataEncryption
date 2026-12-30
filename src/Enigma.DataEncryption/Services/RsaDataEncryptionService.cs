using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.PublicKey;
using Enigma.Core.Hashing.Hmac;
using Enigma.Core.Symmetric.BlockCiphers;
using Enigma.DataEncryption.Internal;

namespace Enigma.DataEncryption;

/// <summary>
/// The default <see cref="IRsaDataEncryptionService"/>, implementing container method <c>0x03</c> on
/// top of Enigma.Core's public-key, HMAC and block-cipher services.
/// </summary>
/// <remarks>
/// Stateless and safe for concurrent use; registered as a singleton by
/// <see cref="Microsoft.Extensions.DependencyInjection.ServiceCollectionExtensions.AddEnigmaDataEncryption"/>.
/// </remarks>
public sealed class RsaDataEncryptionService : IRsaDataEncryptionService
{
    private readonly IBlockCipherServiceFactory _blockCipherServiceFactory;
    private readonly IPublicKeyServiceFactory _publicKeyServiceFactory;
    private readonly IHmacServiceFactory _hmacServiceFactory;
    private readonly IRandomSource _randomSource;

    /// <summary>
    /// Initializes a new instance backed by Enigma.Core's default factories, for use without a
    /// dependency-injection container.
    /// </summary>
    public RsaDataEncryptionService()
        : this(new BlockCipherServiceFactory(), new PublicKeyServiceFactory(), new HmacServiceFactory())
    {
    }

    /// <summary>
    /// Initializes a new instance with caller-supplied Enigma.Core factories. This is the constructor
    /// a dependency-injection container resolves.
    /// </summary>
    /// <param name="blockCipherServiceFactory">Supplies the AEAD block cipher selected by the container's cipher byte.</param>
    /// <param name="publicKeyServiceFactory">Supplies the RSA service that wraps and unwraps the data key.</param>
    /// <param name="hmacServiceFactory">Supplies the HMAC-SHA256 service backing key confirmation.</param>
    /// <exception cref="ArgumentNullException">Any argument is <see langword="null"/>.</exception>
    public RsaDataEncryptionService(
        IBlockCipherServiceFactory blockCipherServiceFactory,
        IPublicKeyServiceFactory publicKeyServiceFactory,
        IHmacServiceFactory hmacServiceFactory)
        : this(blockCipherServiceFactory, publicKeyServiceFactory, hmacServiceFactory, new RandomSource())
    {
    }

    // Test seam: lets the golden-vector suite pin the encrypt path byte-for-byte by supplying a
    // deterministic data key and nonce. Internal by design — see IRandomSource.
    internal RsaDataEncryptionService(
        IBlockCipherServiceFactory blockCipherServiceFactory,
        IPublicKeyServiceFactory publicKeyServiceFactory,
        IHmacServiceFactory hmacServiceFactory,
        IRandomSource randomSource)
    {
        _blockCipherServiceFactory = blockCipherServiceFactory ?? throw new ArgumentNullException(nameof(blockCipherServiceFactory));
        _publicKeyServiceFactory = publicKeyServiceFactory ?? throw new ArgumentNullException(nameof(publicKeyServiceFactory));
        _hmacServiceFactory = hmacServiceFactory ?? throw new ArgumentNullException(nameof(hmacServiceFactory));
        _randomSource = randomSource ?? throw new ArgumentNullException(nameof(randomSource));
    }

    /// <inheritdoc />
    public Task EncryptAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        string publicKeyPem,
        RsaOaepHash oaepHash = RsaOaepHash.Sha256,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        // Validation is synchronous — an argument mistake faults the call, not the returned task — and
        // runs in declaration order, so the first parameter at fault is the one reported.
        if (input is null)
        {
            throw new ArgumentNullException(nameof(input));
        }

        if (output is null)
        {
            throw new ArgumentNullException(nameof(output));
        }

        CipherResolver.ValidateArgument(cipher, nameof(cipher));
        RsaPemCredential.Validate(publicKeyPem, nameof(publicKeyPem));
        RsaOaepHashWire.ValidateArgument(oaepHash, nameof(oaepHash));

        return EncryptCoreAsync(input, output, cipher, publicKeyPem, oaepHash, progress, cancellationToken);
    }

    /// <inheritdoc />
    public Task DecryptAsync(
        Stream input,
        Stream output,
        string privateKeyPem,
        char[]? keyPassword = null,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (input is null)
        {
            throw new ArgumentNullException(nameof(input));
        }

        if (output is null)
        {
            throw new ArgumentNullException(nameof(output));
        }

        RsaPemCredential.Validate(privateKeyPem, nameof(privateKeyPem));

        return DecryptCoreAsync(input, output, privateKeyPem, keyPassword, limits, progress, cancellationToken);
    }

    /// <summary>
    /// The encrypt half of the canonical order (<c>docs/format.md</c> §7.1): data key and nonce, wrap,
    /// header, tag, write, payload — with the data key cleared in a <c>finally</c> that encloses every
    /// use of it.
    /// </summary>
    /// <remarks>
    /// The wrap comes before the header is built, and therefore before anything is written: a public key
    /// Enigma.Core cannot use — including one too small for <paramref name="oaepHash"/> — leaves the
    /// output stream untouched.
    /// </remarks>
    private async Task EncryptCoreAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        string publicKeyPem,
        RsaOaepHash oaepHash,
        IProgress<int>? progress,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        byte[] nonce = _randomSource.GenerateRandomBytes(DataEncryptionDefaults.NonceSizeBytes);

        byte[]? dataKey = null;
        try
        {
            // Unlike the password methods, the data key is generated rather than derived: RSA transports
            // it, so it never needs to be reproducible from a credential.
            dataKey = _randomSource.GenerateRandomBytes(DataEncryptionDefaults.DataKeySizeBytes);

            byte[] wrappedKey = RsaKeyTransport.Wrap(
                _publicKeyServiceFactory.CreatePublicKeyService(),
                dataKey,
                publicKeyPem,
                oaepHash,
                nameof(publicKeyPem));

            byte[] header = await HeaderWriter.WriteRsaHeaderAsync(
                output,
                cipher,
                oaepHash,
                nonce,
                wrappedKey,
                dataKey,
                _hmacServiceFactory.CreateHmacSha256Service(),
                cancellationToken).ConfigureAwait(false);

            await PayloadCipher.EncryptAsync(
                _blockCipherServiceFactory,
                cipher,
                input,
                output,
                dataKey,
                nonce,
                header,
                progress,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptoHelpers.Clear(dataKey);
        }
    }

    /// <summary>
    /// The decrypt half of the canonical order (<c>docs/format.md</c> §7.2): parse and bound the header,
    /// unwrap, confirm the key, then — and only then — touch the payload.
    /// </summary>
    private async Task DecryptCoreAsync(
        Stream input,
        Stream output,
        string privateKeyPem,
        char[]? keyPassword,
        DataEncryptionLimits? limits,
        IProgress<int>? progress,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        ParsedHeader parsed = await HeaderReader.ReadAsync(
            input,
            EncryptionMethod.Rsa,
            limits ?? DataEncryptionLimits.Default,
            cancellationToken).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();

        // Non-null for method 0x03: HeaderReader populates it, bounded by MaxWrappedKeyLength, or throws.
        byte[] wrappedKey = parsed.WrappedKey!;

        byte[]? dataKey = null;
        try
        {
            // Non-null for method 0x03 too: the reader resolves offset 5 or throws. The hash comes from
            // the container, never from the caller — docs/format.md §3.3.
            dataKey = RsaKeyTransport.Unwrap(
                _publicKeyServiceFactory.CreatePublicKeyService(),
                wrappedKey,
                privateKeyPem,
                keyPassword,
                parsed.RsaOaepHash!.Value,
                EncryptionMethod.Rsa,
                nameof(privateKeyPem));

            if (!KeyConfirmation.Verify(
                    _hmacServiceFactory.CreateHmacSha256Service(),
                    dataKey,
                    parsed.BytesBeforeTag,
                    parsed.KeyConfirmationTag))
            {
                throw new DataDecryptionException(
                    "The RSA private key is wrong: the container's key-confirmation tag does not match the unwrapped data key. No payload byte was read.");
            }

            await PayloadCipher.DecryptAsync(
                _blockCipherServiceFactory,
                parsed.Header.Cipher,
                input,
                output,
                dataKey,
                parsed.Nonce,
                parsed.HeaderBytes,
                progress,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptoHelpers.Clear(dataKey);
        }
    }
}
