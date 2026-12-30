using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.DataEncryption.Internal;

namespace Enigma.DataEncryption;

/// <content>The file-path wrappers of the Argon2 method.</content>
public static partial class DataEncryptionFileExtensions
{
    /// <summary>Encrypts <paramref name="inputPath"/> to <paramref name="outputPath"/> with Argon2id, using a password supplied as raw bytes.</summary>
    /// <param name="service">The Argon2 service performing the operation.</param>
    /// <param name="inputPath">Path of the plaintext file to read.</param>
    /// <param name="outputPath">Path of the container file to write. <b>Overwritten if it exists</b>; deleted if the operation fails.</param>
    /// <param name="cipher">The AEAD block cipher to protect the payload with.</param>
    /// <param name="password">The password bytes, used as supplied and never cleared by this method.</param>
    /// <param name="iterations">
    /// Passes over memory. Defaults to <see cref="DataEncryptionDefaults.Argon2Iterations"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2Iterations"/>, decryption needs wider limits.
    /// </param>
    /// <param name="memorySizeKb">
    /// Memory cost in kibibytes. Defaults to <see cref="DataEncryptionDefaults.Argon2MemorySizeKb"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2MemorySizeKb"/>, decryption needs wider limits.
    /// </param>
    /// <param name="degreeOfParallelism">
    /// Parallel lanes. Defaults to <see cref="DataEncryptionDefaults.Argon2DegreeOfParallelism"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2DegreeOfParallelism"/>, decryption needs wider limits.
    /// </param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous encryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="password"/> is empty, or <paramref name="cipher"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/>, <paramref name="memorySizeKb"/> or <paramref name="degreeOfParallelism"/> is not greater than zero.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task EncryptFileAsync(
        this IArgon2DataEncryptionService service,
        string inputPath,
        string outputPath,
        Cipher cipher,
        byte[] password,
        int iterations = DataEncryptionDefaults.Argon2Iterations,
        int memorySizeKb = DataEncryptionDefaults.Argon2MemorySizeKb,
        int degreeOfParallelism = DataEncryptionDefaults.Argon2DegreeOfParallelism,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        CipherResolver.ValidateArgument(cipher, nameof(cipher));
        PasswordCredential.Validate(password, nameof(password));
        CostParameters.ValidateArgon2(iterations, memorySizeKb, degreeOfParallelism);

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.EncryptAsync(
                input, output, cipher, password, iterations, memorySizeKb, degreeOfParallelism,
                progress, cancellationToken));
    }

    /// <summary>Encrypts <paramref name="inputPath"/> to <paramref name="outputPath"/> with Argon2id, using a password supplied as characters.</summary>
    /// <param name="service">The Argon2 service performing the operation.</param>
    /// <param name="inputPath">Path of the plaintext file to read.</param>
    /// <param name="outputPath">Path of the container file to write. <b>Overwritten if it exists</b>; deleted if the operation fails.</param>
    /// <param name="cipher">The AEAD block cipher to protect the payload with.</param>
    /// <param name="password">The password characters. UTF-8-encoded into a temporary buffer that is cleared before returning; the caller's array is untouched.</param>
    /// <param name="iterations">
    /// Passes over memory. Defaults to <see cref="DataEncryptionDefaults.Argon2Iterations"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2Iterations"/>, decryption needs wider limits.
    /// </param>
    /// <param name="memorySizeKb">
    /// Memory cost in kibibytes. Defaults to <see cref="DataEncryptionDefaults.Argon2MemorySizeKb"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2MemorySizeKb"/>, decryption needs wider limits.
    /// </param>
    /// <param name="degreeOfParallelism">
    /// Parallel lanes. Defaults to <see cref="DataEncryptionDefaults.Argon2DegreeOfParallelism"/>.
    /// Above <see cref="DataEncryptionLimits.MaxArgon2DegreeOfParallelism"/>, decryption needs wider limits.
    /// </param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous encryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="password"/> is empty, or <paramref name="cipher"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/>, <paramref name="memorySizeKb"/> or <paramref name="degreeOfParallelism"/> is not greater than zero.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task EncryptFileAsync(
        this IArgon2DataEncryptionService service,
        string inputPath,
        string outputPath,
        Cipher cipher,
        char[] password,
        int iterations = DataEncryptionDefaults.Argon2Iterations,
        int memorySizeKb = DataEncryptionDefaults.Argon2MemorySizeKb,
        int degreeOfParallelism = DataEncryptionDefaults.Argon2DegreeOfParallelism,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        CipherResolver.ValidateArgument(cipher, nameof(cipher));
        PasswordCredential.Validate(password, nameof(password));
        CostParameters.ValidateArgon2(iterations, memorySizeKb, degreeOfParallelism);

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.EncryptAsync(
                input, output, cipher, password, iterations, memorySizeKb, degreeOfParallelism,
                progress, cancellationToken));
    }

    /// <summary>Decrypts the Argon2 container at <paramref name="inputPath"/> to <paramref name="outputPath"/>, using a password supplied as raw bytes.</summary>
    /// <param name="service">The Argon2 service performing the operation.</param>
    /// <param name="inputPath">Path of the container file to read.</param>
    /// <param name="outputPath">Path of the plaintext file to write. <b>Overwritten if it exists</b>; deleted if the operation fails, so a wrong password leaves no truncated plaintext behind.</param>
    /// <param name="password">The password bytes, used as supplied and never cleared by this method.</param>
    /// <param name="limits">Header bounds applied before any memory is allocated or derivation work done. Pass <see langword="null"/> to use <see cref="DataEncryptionLimits.Default"/>.</param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous decryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="password"/> is empty.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="DataEncryptionFormatException">The file is not a valid Argon2 container, or a cost field is out of bounds.</exception>
    /// <exception cref="DataDecryptionException">The password is wrong, or the payload fails authentication.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task DecryptFileAsync(
        this IArgon2DataEncryptionService service,
        string inputPath,
        string outputPath,
        byte[] password,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        PasswordCredential.Validate(password, nameof(password));

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.DecryptAsync(
                input, output, password, limits, progress, cancellationToken));
    }

    /// <summary>Decrypts the Argon2 container at <paramref name="inputPath"/> to <paramref name="outputPath"/>, using a password supplied as characters.</summary>
    /// <param name="service">The Argon2 service performing the operation.</param>
    /// <param name="inputPath">Path of the container file to read.</param>
    /// <param name="outputPath">Path of the plaintext file to write. <b>Overwritten if it exists</b>; deleted if the operation fails, so a wrong password leaves no truncated plaintext behind.</param>
    /// <param name="password">The password characters. UTF-8-encoded into a temporary buffer that is cleared before returning; the caller's array is untouched.</param>
    /// <param name="limits">Header bounds applied before any memory is allocated or derivation work done. Pass <see langword="null"/> to use <see cref="DataEncryptionLimits.Default"/>.</param>
    /// <param name="progress">Optional progress receiver, reporting <b>payload bytes processed</b>.</param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous decryption.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="service"/>, <paramref name="inputPath"/>, <paramref name="outputPath"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A path is empty, both paths are the same, or <paramref name="password"/> is empty.</exception>
    /// <exception cref="IOException">A file could not be opened, read or written.</exception>
    /// <exception cref="DataEncryptionFormatException">The file is not a valid Argon2 container, or a cost field is out of bounds.</exception>
    /// <exception cref="DataDecryptionException">The password is wrong, or the payload fails authentication.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled; the partial output file has been deleted.</exception>
    public static Task DecryptFileAsync(
        this IArgon2DataEncryptionService service,
        string inputPath,
        string outputPath,
        char[] password,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateTarget(service, inputPath, outputPath);
        PasswordCredential.Validate(password, nameof(password));

        return RunAsync(
            inputPath,
            outputPath,
            (input, output) => service.DecryptAsync(
                input, output, password, limits, progress, cancellationToken));
    }
}
