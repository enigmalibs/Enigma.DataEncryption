using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.Core.Hashing.Hmac;
using Enigma.Core.Symmetric.BlockCiphers;
using Enigma.DataEncryption.Internal;

namespace Enigma.DataEncryption;

/// <summary>
/// The default <see cref="IMLKemDataEncryptionService"/>, implementing container method <c>0x04</c>
/// on top of Enigma.Core's ML-KEM, HMAC and block-cipher services.
/// </summary>
/// <remarks>
/// Stateless and safe for concurrent use; registered as a singleton by
/// <see cref="Microsoft.Extensions.DependencyInjection.ServiceCollectionExtensions.AddEnigmaDataEncryption"/>.
/// </remarks>
// ReSharper disable once InconsistentNaming
public sealed class MLKemDataEncryptionService : IMLKemDataEncryptionService
{
    private readonly IBlockCipherServiceFactory _blockCipherServiceFactory;
    private readonly IMLKemServiceFactory _mlKemServiceFactory;
    private readonly IHmacServiceFactory _hmacServiceFactory;
    private readonly IRandomSource _randomSource;

    /// <summary>
    /// Initializes a new instance backed by Enigma.Core's default factories, for use without a
    /// dependency-injection container.
    /// </summary>
    public MLKemDataEncryptionService()
        : this(new BlockCipherServiceFactory(), new MLKemServiceFactory(), new HmacServiceFactory())
    {
    }

    /// <summary>
    /// Initializes a new instance with caller-supplied Enigma.Core factories. This is the constructor
    /// a dependency-injection container resolves.
    /// </summary>
    /// <param name="blockCipherServiceFactory">Supplies the AEAD block cipher selected by the container's cipher byte.</param>
    /// <param name="mlKemServiceFactory">Supplies the ML-KEM service for the container's parameter set.</param>
    /// <param name="hmacServiceFactory">Supplies the HMAC-SHA256 service backing key confirmation.</param>
    /// <exception cref="ArgumentNullException">Any argument is <see langword="null"/>.</exception>
    public MLKemDataEncryptionService(
        IBlockCipherServiceFactory blockCipherServiceFactory,
        IMLKemServiceFactory mlKemServiceFactory,
        IHmacServiceFactory hmacServiceFactory)
        : this(blockCipherServiceFactory, mlKemServiceFactory, hmacServiceFactory, new RandomSource())
    {
    }

    // Test seam: lets the golden-vector suite pin the encrypt path byte-for-byte by supplying a
    // deterministic nonce. Internal by design — see IRandomSource.
    internal MLKemDataEncryptionService(
        IBlockCipherServiceFactory blockCipherServiceFactory,
        IMLKemServiceFactory mlKemServiceFactory,
        IHmacServiceFactory hmacServiceFactory,
        IRandomSource randomSource)
    {
        _blockCipherServiceFactory = blockCipherServiceFactory ?? throw new ArgumentNullException(nameof(blockCipherServiceFactory));
        _mlKemServiceFactory = mlKemServiceFactory ?? throw new ArgumentNullException(nameof(mlKemServiceFactory));
        _hmacServiceFactory = hmacServiceFactory ?? throw new ArgumentNullException(nameof(hmacServiceFactory));
        _randomSource = randomSource ?? throw new ArgumentNullException(nameof(randomSource));
    }

    /// <inheritdoc />
    public Task EncryptAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        byte[] publicKey,
        MLKemParameterSet parameterSet = MLKemParameterSet.MLKem1024,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        // Validation is synchronous — an argument mistake faults the call, not the returned task — and
        // runs in declaration order, so the first parameter at fault is the one reported.
        if (input is null) throw new ArgumentNullException(nameof(input));
        if (output is null) throw new ArgumentNullException(nameof(output));
        CipherResolver.ValidateArgument(cipher, nameof(cipher));
        ValidateKey(publicKey, nameof(publicKey));
        MLKemParameterSetWire.ValidateArgument(parameterSet, nameof(parameterSet));

        return EncryptCoreAsync(input, output, cipher, publicKey, parameterSet, progress, cancellationToken);
    }

    /// <inheritdoc />
    public Task DecryptAsync(
        Stream input,
        Stream output,
        byte[] privateKey,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        if (output is null) throw new ArgumentNullException(nameof(output));
        ValidateKey(privateKey, nameof(privateKey));

        return DecryptCoreAsync(input, output, privateKey, limits, progress, cancellationToken);
    }

    /// <summary>
    /// The encrypt half of the canonical order (<c>docs/format.md</c> §7.1): nonce, encapsulate, header, tag,
    /// write, payload — with the shared secret cleared in a <c>finally</c> that encloses every use of it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The data key is never generated here.</b> Encapsulation produces it: the 32-byte FIPS 203 shared
    /// secret <i>is</i> the data key, with no further derivation (<c>docs/format.md</c> §3.4). So this method
    /// asks <see cref="IRandomSource"/> for the nonce and nothing else — the one method of the four that
    /// draws no key material of its own.
    /// </para>
    /// <para>
    /// The encapsulation comes before the header is built, and therefore before anything is written: a public
    /// key Enigma.Core cannot use leaves the output stream untouched.
    /// </para>
    /// </remarks>
    private async Task EncryptCoreAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        byte[] publicKey,
        MLKemParameterSet parameterSet,
        IProgress<int>? progress,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        byte[] nonce = _randomSource.GenerateRandomBytes(DataEncryptionDefaults.NonceSizeBytes);

        byte[]? dataKey = null;
        try
        {
            byte[] encapsulation;
            (encapsulation, dataKey) = MLKemKeyTransport.Encapsulate(
                _mlKemServiceFactory.CreateMLKemService(parameterSet),
                publicKey,
                parameterSet,
                nameof(publicKey));

            byte[] header = await HeaderWriter.WriteMLKemHeaderAsync(
                output,
                cipher,
                parameterSet,
                nonce,
                encapsulation,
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
    /// decapsulate, confirm the key, then — and only then — touch the payload.
    /// </summary>
    /// <remarks>
    /// <b>This is the method the key-confirmation tag exists for.</b> FIPS 203 implicit rejection means
    /// decapsulating with a well-formed but wrong private key <i>succeeds</i>, returning a different 32-byte
    /// secret — so the tag is the only thing standing between a wrong key and streaming the whole payload
    /// before the GCM tag finally disagrees (§6.3).
    /// </remarks>
    private async Task DecryptCoreAsync(
        Stream input,
        Stream output,
        byte[] privateKey,
        DataEncryptionLimits? limits,
        IProgress<int>? progress,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        ParsedHeader parsed = await HeaderReader.ReadAsync(
            input,
            EncryptionMethod.MLKem,
            limits ?? DataEncryptionLimits.Default,
            cancellationToken).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();

        // Both are non-null for method 0x04: HeaderReader populates them — the parameter set from offset 5,
        // the encapsulation bounded by MaxEncapsulationLength — or throws.
        byte[] encapsulation = parsed.Encapsulation!;
        MLKemParameterSet parameterSet = parsed.MLKemParameterSet!.Value;

        byte[]? dataKey = null;
        try
        {
            dataKey = MLKemKeyTransport.Decapsulate(
                _mlKemServiceFactory.CreateMLKemService(parameterSet),
                encapsulation,
                privateKey,
                parameterSet);

            if (!KeyConfirmation.Verify(
                    _hmacServiceFactory.CreateHmacSha256Service(),
                    dataKey,
                    parsed.BytesBeforeTag,
                    parsed.KeyConfirmationTag))
            {
                throw new DataDecryptionException(
                    "The ML-KEM private key is wrong: the container's key-confirmation tag does not match the decapsulated shared secret. FIPS 203 implicit rejection means decapsulation itself could not report this. No payload byte was read.");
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

    private static void ValidateKey(byte[] key, string paramName)
    {
        if (key is null) throw new ArgumentNullException(paramName);

        if (key.Length == 0)
        {
            throw new ArgumentException("The ML-KEM key must not be empty.", paramName);
        }
    }
}
