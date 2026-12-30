using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.PublicKey;
using Enigma.DataEncryption.Internal;

namespace Enigma.DataEncryption;

/// <content>The file-path wrappers of the RSA method.</content>
public static partial class DataEncryptionFileExtensions
{
    /// <summary>Encrypts <paramref name="inputPath"/> to <paramref name="outputPath"/> for the holder of the private key matching <paramref name="publicKeyPem"/>.</summary>
    /// <param name="service">The RSA service performing the operation.</param>
    /// <param name="inputPath">Path of the plaintext file to read.</param>
    /// <param name="outputPath">Path of the container file to write. <b>Overwritten if it exists</b>; deleted if the operation fails.</param>
    /// <param name="cipher">The AEAD block cipher to protect the payload with.</param>
    /// <param name="publicKeyPem">The recipient's RSA public key, PEM-encoded.</param>
    /// <param name="oaepHash">The hash backing the OAEP padding, recorded in the header. SHA-256 (the default), SHA-384 and SHA-512 are accepted; SHA-1 is rejected. Validated <b>before either file is opened</b>.</param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous encryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="publicKeyPem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="publicKeyPem"/> is empty, not a readable RSA public-key PEM, or too small to wrap a 32-byte data key under <paramref name="oaepHash"/>; or <paramref name="cipher"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="oaepHash"/> is SHA-1, which this format does not accept, or is not a defined value.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task EncryptFileAsync(
        this IRsaDataEncryptionService service,
        string inputPath,
        string outputPath,
        Cipher cipher,
        string publicKeyPem,
        RsaOaepHash oaepHash = RsaOaepHash.Sha256,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        CipherResolver.ValidateArgument(cipher, nameof(cipher));
        RsaPemCredential.Validate(publicKeyPem, nameof(publicKeyPem));
        RsaOaepHashWire.ValidateArgument(oaepHash, nameof(oaepHash));

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.EncryptAsync(
                input, output, cipher, publicKeyPem, oaepHash, progress, cancellationToken));
    }

    /// <summary>Decrypts the RSA container at <paramref name="inputPath"/> to <paramref name="outputPath"/>.</summary>
    /// <param name="service">The RSA service performing the operation.</param>
    /// <param name="inputPath">Path of the container file to read.</param>
    /// <param name="outputPath">Path of the plaintext file to write. <b>Overwritten if it exists</b>; deleted if the operation fails, so a wrong key leaves no truncated plaintext behind.</param>
    /// <param name="privateKeyPem">The recipient's RSA private key, PEM-encoded; may be an encrypted private-key PEM.</param>
    /// <param name="keyPassword">The passphrase protecting an encrypted <paramref name="privateKeyPem"/>, or <see langword="null"/> if it is unencrypted. Never cleared by this method.</param>
    /// <param name="limits">Header bounds applied before the wrapped key is allocated or read. Pass <see langword="null"/> to use <see cref="DataEncryptionLimits.Default"/>.</param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous decryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="privateKeyPem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="privateKeyPem"/> is empty or not a readable RSA private-key PEM.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="DataEncryptionFormatException">The file is not a valid RSA container, its OAEP-hash byte is undefined or the reserved SHA-1 value, or the wrapped-key length is out of bounds.</exception>
    /// <exception cref="DataDecryptionException">The private key does not match the container, or the payload fails authentication.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task DecryptFileAsync(
        this IRsaDataEncryptionService service,
        string inputPath,
        string outputPath,
        string privateKeyPem,
        char[]? keyPassword = null,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        RsaPemCredential.Validate(privateKeyPem, nameof(privateKeyPem));

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.DecryptAsync(
                input, output, privateKeyPem, keyPassword, limits, progress, cancellationToken));
    }
}
