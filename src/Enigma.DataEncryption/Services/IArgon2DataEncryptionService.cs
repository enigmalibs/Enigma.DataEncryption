using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Enigma.DataEncryption;

/// <summary>
/// Encrypts and decrypts data with a password, deriving the 32-byte data key with <b>Argon2id</b>
/// (container method <c>0x02</c>).
/// </summary>
/// <remarks>
/// <para>
/// Produces a self-describing container: a 61-byte plaintext header (magic, method, version, cipher,
/// GCM nonce, salt, iterations, degree of parallelism, memory size in KiB, key-confirmation tag)
/// followed by the AEAD payload. The complete header is passed as GCM associated data, so any header
/// edit is an authentication failure. See <c>docs/format.md</c> §3.2.
/// </para>
/// <para>
/// The variant is always Argon2id at version 1.3; only the three cost parameters are caller-settable.
/// Argon2id's memory-hardness is what makes it the preferred password method here — attack cost
/// scales with memory as well as time.
/// </para>
/// <para>
/// <b>Note for readers of the predecessor's format.</b> This format stores the memory cost directly
/// in <b>kibibytes</b>, not as the power-of-two exponent
/// <c>Enigma.Cryptography.DataEncryption</c> used.
/// </para>
/// <para>
/// <b>The key derivation runs on the calling thread.</b> Reading and writing the streams is asynchronous,
/// but deriving the key is computation: some hundreds of milliseconds at the default costs, during which the call does not return and the
/// cancellation token is not observed. From a user-interface thread, start the call with
/// <see cref="Task.Run(Func{Task})"/>.
/// </para>
/// <para>Implementations are stateless and safe for concurrent use.</para>
/// </remarks>
public interface IArgon2DataEncryptionService
{
    /// <summary>
    /// Encrypts <paramref name="input"/> into <paramref name="output"/> under a password supplied as
    /// raw bytes.
    /// </summary>
    /// <param name="input">The plaintext stream, read to its end.</param>
    /// <param name="output">The stream the container is written to — header first, then payload.</param>
    /// <param name="cipher">The AEAD block cipher to protect the payload with.</param>
    /// <param name="password">
    /// The password bytes, used as supplied. The array is neither mutated nor cleared: the caller
    /// owns both its encoding and its lifetime.
    /// </param>
    /// <param name="iterations">
    /// The number of passes over memory (the time cost), written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2Iterations"/> (3).
    /// Decryption refuses more than <b>64</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2Iterations"/>.
    /// </param>
    /// <param name="memorySizeKb">
    /// The memory cost in kibibytes, written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2MemorySizeKb"/> (65,536 KiB = 64 MiB).
    /// Decryption refuses more than <b>1,048,576</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2MemorySizeKb"/>.
    /// </param>
    /// <param name="degreeOfParallelism">
    /// The number of parallel lanes, written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2DegreeOfParallelism"/> (4).
    /// Decryption refuses more than <b>64</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2DegreeOfParallelism"/>.
    /// </param>
    /// <param name="progress">
    /// Optional progress receiver, reporting <b>payload bytes processed</b>. Header bytes are not
    /// counted.
    /// </param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous encryption.</returns>
    /// <remarks>
    /// Neither stream is disposed, and both are left wherever the operation ended. The data key and
    /// the key-confirmation key derived internally are cleared before returning; the caller-supplied
    /// <paramref name="password"/> is not.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/>, <paramref name="output"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> is empty, or <paramref name="cipher"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/>, <paramref name="memorySizeKb"/> or <paramref name="degreeOfParallelism"/> is not greater than zero.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
    Task EncryptAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        byte[] password,
        int iterations = DataEncryptionDefaults.Argon2Iterations,
        int memorySizeKb = DataEncryptionDefaults.Argon2MemorySizeKb,
        int degreeOfParallelism = DataEncryptionDefaults.Argon2DegreeOfParallelism,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts <paramref name="input"/> into <paramref name="output"/> under a password supplied as
    /// characters.
    /// </summary>
    /// <param name="input">The plaintext stream, read to its end.</param>
    /// <param name="output">The stream the container is written to — header first, then payload.</param>
    /// <param name="cipher">The AEAD block cipher to protect the payload with.</param>
    /// <param name="password">
    /// The password characters. They are UTF-8-encoded into a temporary buffer which is cleared
    /// before returning; the caller's own array is neither mutated nor cleared.
    /// </param>
    /// <param name="iterations">
    /// The number of passes over memory (the time cost), written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2Iterations"/> (3).
    /// Decryption refuses more than <b>64</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2Iterations"/>.
    /// </param>
    /// <param name="memorySizeKb">
    /// The memory cost in kibibytes, written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2MemorySizeKb"/> (65,536 KiB = 64 MiB).
    /// Decryption refuses more than <b>1,048,576</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2MemorySizeKb"/>.
    /// </param>
    /// <param name="degreeOfParallelism">
    /// The number of parallel lanes, written into the header. Defaults to
    /// <see cref="DataEncryptionDefaults.Argon2DegreeOfParallelism"/> (4).
    /// Decryption refuses more than <b>64</b> by default: to use a higher value, every reader must raise
    /// <see cref="DataEncryptionLimits.MaxArgon2DegreeOfParallelism"/>.
    /// </param>
    /// <param name="progress">
    /// Optional progress receiver, reporting <b>payload bytes processed</b>. Header bytes are not
    /// counted.
    /// </param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous encryption.</returns>
    /// <remarks>
    /// Neither stream is disposed, and both are left wherever the operation ended. The data key and
    /// the key-confirmation key derived internally are cleared before returning; the caller-supplied
    /// <paramref name="password"/> is not.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/>, <paramref name="output"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> is empty, or <paramref name="cipher"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/>, <paramref name="memorySizeKb"/> or <paramref name="degreeOfParallelism"/> is not greater than zero.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
    Task EncryptAsync(
        Stream input,
        Stream output,
        Cipher cipher,
        char[] password,
        int iterations = DataEncryptionDefaults.Argon2Iterations,
        int memorySizeKb = DataEncryptionDefaults.Argon2MemorySizeKb,
        int degreeOfParallelism = DataEncryptionDefaults.Argon2DegreeOfParallelism,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts an Argon2 container from <paramref name="input"/> into <paramref name="output"/>,
    /// under a password supplied as raw bytes.
    /// </summary>
    /// <param name="input">
    /// The container stream, positioned at the magic. <b>It need not be seekable</b> — the header is
    /// read forward, once, and the payload is streamed from wherever it ended.
    /// </param>
    /// <param name="output">
    /// The stream the recovered plaintext is written to. <b>Do not trust its content before the returned task
    /// has completed successfully</b>: see the remarks.
    /// </param>
    /// <param name="password">
    /// The password bytes, used as supplied. The array is neither mutated nor cleared: the caller
    /// owns both its encoding and its lifetime.
    /// </param>
    /// <param name="limits">
    /// Bounds applied to the header's iteration, memory and parallelism fields before any memory is
    /// allocated or any derivation work is done. Pass <see langword="null"/> to use
    /// <see cref="DataEncryptionLimits.Default"/>.
    /// </param>
    /// <param name="progress">
    /// Optional progress receiver, reporting <b>payload bytes processed</b>. Header bytes are not
    /// counted.
    /// </param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous decryption.</returns>
    /// <remarks>
    /// Neither stream is disposed, and both are left wherever the operation ended. The data key and
    /// the key-confirmation key derived internally are cleared before returning; the caller-supplied
    /// <paramref name="password"/> is not.
    /// <para>
    /// <b>Plaintext is written before it is verified.</b> GCM authenticates the payload at its last byte, so a
    /// modified container can put any amount of data in <paramref name="output"/> before
    /// <see cref="DataDecryptionException"/> is thrown. Do not act on the output while the task runs, and
    /// discard it if the task fails or is cancelled. The file-path overloads in
    /// <see cref="DataEncryptionFileExtensions"/> delete it for you.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/>, <paramref name="output"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> is empty.</exception>
    /// <exception cref="IOException">Reading or writing a stream failed. Any exception a stream throws propagates unchanged; it is never reported as a malformed container.</exception>
    /// <exception cref="DataEncryptionFormatException">The header is not a valid Argon2 container, or a cost field is out of bounds.</exception>
    /// <exception cref="DataDecryptionException">The password is wrong (key-confirmation mismatch), or the payload fails authentication.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
    Task DecryptAsync(
        Stream input,
        Stream output,
        byte[] password,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts an Argon2 container from <paramref name="input"/> into <paramref name="output"/>,
    /// under a password supplied as characters.
    /// </summary>
    /// <param name="input">
    /// The container stream, positioned at the magic. <b>It need not be seekable</b> — the header is
    /// read forward, once, and the payload is streamed from wherever it ended.
    /// </param>
    /// <param name="output">
    /// The stream the recovered plaintext is written to. <b>Do not trust its content before the returned task
    /// has completed successfully</b>: see the remarks.
    /// </param>
    /// <param name="password">
    /// The password characters. They are UTF-8-encoded into a temporary buffer which is cleared
    /// before returning; the caller's own array is neither mutated nor cleared.
    /// </param>
    /// <param name="limits">
    /// Bounds applied to the header's iteration, memory and parallelism fields before any memory is
    /// allocated or any derivation work is done. Pass <see langword="null"/> to use
    /// <see cref="DataEncryptionLimits.Default"/>.
    /// </param>
    /// <param name="progress">
    /// Optional progress receiver, reporting <b>payload bytes processed</b>. Header bytes are not
    /// counted.
    /// </param>
    /// <param name="cancellationToken">Optional token to cancel the operation.</param>
    /// <returns>A task representing the asynchronous decryption.</returns>
    /// <remarks>
    /// Neither stream is disposed, and both are left wherever the operation ended. The data key and
    /// the key-confirmation key derived internally are cleared before returning; the caller-supplied
    /// <paramref name="password"/> is not.
    /// <para>
    /// <b>Plaintext is written before it is verified.</b> GCM authenticates the payload at its last byte, so a
    /// modified container can put any amount of data in <paramref name="output"/> before
    /// <see cref="DataDecryptionException"/> is thrown. Do not act on the output while the task runs, and
    /// discard it if the task fails or is cancelled. The file-path overloads in
    /// <see cref="DataEncryptionFileExtensions"/> delete it for you.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/>, <paramref name="output"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> is empty.</exception>
    /// <exception cref="IOException">Reading or writing a stream failed. Any exception a stream throws propagates unchanged; it is never reported as a malformed container.</exception>
    /// <exception cref="DataEncryptionFormatException">The header is not a valid Argon2 container, or a cost field is out of bounds.</exception>
    /// <exception cref="DataDecryptionException">The password is wrong (key-confirmation mismatch), or the payload fails authentication.</exception>
    /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
    Task DecryptAsync(
        Stream input,
        Stream output,
        char[] password,
        DataEncryptionLimits? limits = null,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);
}
