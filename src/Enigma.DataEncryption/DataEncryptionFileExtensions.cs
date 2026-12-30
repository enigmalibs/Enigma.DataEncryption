using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace Enigma.DataEncryption;

/// <summary>
/// File-path convenience wrappers over the stream-based encryption services: open the two files, run
/// the operation, and clean up after a failure. Fourteen methods — an encrypt/decrypt pair per
/// credential shape.
/// </summary>
/// <remarks>
/// <para>Every method in this class shares three deliberate, load-bearing semantics.</para>
/// <list type="number">
///   <item><description>
///     <b>Input</b> is opened <c>FileMode.Open</c>, <c>FileAccess.Read</c>, <c>FileShare.Read</c>,
///     <c>bufferSize: 4096</c>, <c>useAsync: true</c> — so other readers may hold it open concurrently.
///   </description></item>
///   <item><description>
///     <b>Output</b> is opened <c>FileMode.Create</c> — <b>create-or-overwrite</b>: an existing file at
///     <c>outputPath</c> is truncated without warning — with <c>FileAccess.Write</c>,
///     <c>FileShare.None</c>, <c>bufferSize: 4096</c>, <c>useAsync: true</c>.
///   </description></item>
///   <item><description>
///     <b>On any failure — including cancellation — the partial output file is deleted</b> before the
///     exception propagates. A failed decrypt therefore never leaves a truncated plaintext on disk.
///     The delete is best-effort: if it fails, that failure is swallowed rather than allowed to mask
///     the original exception. <b>Only a file this call has opened is deleted</b>: when the output
///     cannot be opened, because it is read-only or in use, the existing file is left as it was.
///   </description></item>
/// </list>
/// <para>
/// <b>Arguments are validated before either file is opened.</b> Since the output is opened
/// <c>FileMode.Create</c>, validating afterwards would truncate an existing file only to delete it
/// again — so a bad argument leaves the filesystem untouched, and the create-then-delete cycle is
/// reserved for failures that genuinely required the attempt. An <c>outputPath</c> that names the same
/// path as <c>inputPath</c> is one of those bad arguments: no operation here works in place.
/// </para>
/// <para>
/// These are extension methods on the service interfaces rather than members of the implementations,
/// so they compose with any implementation — including a test double.
/// </para>
/// <para>
/// Credential handling matches the underlying stream overloads exactly: caller-supplied arrays are
/// neither mutated nor cleared, and <c>char[]</c> passwords are UTF-8-encoded into a temporary buffer
/// that is cleared before returning. Progress reports <b>payload bytes processed</b>; header bytes are
/// not counted.
/// </para>
/// </remarks>
public static partial class DataEncryptionFileExtensions
{
    /// <summary>
    /// The <see cref="FileStream"/> buffer size both files are opened with, in bytes.
    /// </summary>
    private const int FileBufferSize = 4096;

    /// <summary>
    /// Opens both files, runs <paramref name="operation"/> over them, and deletes the output if the
    /// operation fails.
    /// </summary>
    /// <param name="inputPath">The file to read.</param>
    /// <param name="outputPath">The file to write, create-or-overwrite.</param>
    /// <param name="operation">The stream-based service call to delegate to.</param>
    /// <returns>A task representing the operation.</returns>
    /// <remarks>
    /// <para>
    /// <b>Both files are opened outside the <c>try</c>, so a failure to open either deletes nothing.</b>
    /// Until the output is open, the file at <paramref name="outputPath"/> is the caller's and not this
    /// call's: it may be read-only, in use, or the input itself reached through a link, and deleting it
    /// would destroy data this call never wrote.
    /// </para>
    /// <para>
    /// The <c>using</c> block that closes the output lies <b>inside</b> the <c>try</c>, so the file is
    /// flushed and closed before the <c>catch</c> runs. Deleting a file this process still holds open fails
    /// on Windows, so the ordering is what makes the cleanup actually work rather than merely be attempted.
    /// It also means a failure to flush the last bytes is cleaned up like any other.
    /// </para>
    /// </remarks>
    private static async Task RunAsync(
        string inputPath,
        string outputPath,
        Func<Stream, Stream, Task> operation)
    {
        using FileStream input = new(
            inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, FileBufferSize, useAsync: true);

        FileStream output = new(
            outputPath, FileMode.Create, FileAccess.Write, FileShare.None, FileBufferSize, useAsync: true);

        try
        {
            using (output)
            {
                await operation(input, output).ConfigureAwait(false);
            }
        }
        catch
        {
            TryDelete(outputPath);
            throw;
        }
    }

    /// <summary>Deletes a file, ignoring the failure modes a cleanup path must not turn into its own error.</summary>
    /// <param name="path">The file to remove.</param>
    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Best-effort by contract: the exception that caused the cleanup is the one worth reporting,
            // and replacing it with "could not delete the partial output" would hide the real failure.
        }
        catch (UnauthorizedAccessException)
        {
            // Same reasoning: a read-only or locked output file is not why the operation failed.
        }
    }

    /// <summary>Validates the receiver and the two paths — everything these wrappers own themselves.</summary>
    /// <param name="service">The service the extension method was invoked on.</param>
    /// <param name="inputPath">The caller's input path.</param>
    /// <param name="outputPath">The caller's output path.</param>
    /// <exception cref="ArgumentNullException">Any argument is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Either path is empty, or both name the same path.</exception>
    private static void ValidateTarget(object service, string inputPath, string outputPath)
    {
        if (service is null)
        {
            throw new ArgumentNullException(nameof(service));
        }

        if (inputPath is null)
        {
            throw new ArgumentNullException(nameof(inputPath));
        }

        if (outputPath is null)
        {
            throw new ArgumentNullException(nameof(outputPath));
        }

        if (inputPath.Length == 0)
        {
            throw new ArgumentException("The input path must not be empty.", nameof(inputPath));
        }

        if (outputPath.Length == 0)
        {
            throw new ArgumentException("The output path must not be empty.", nameof(outputPath));
        }

        if (IsSamePath(inputPath, outputPath))
        {
            throw new ArgumentException(
                "The output path must differ from the input path: a file cannot be encrypted or decrypted in place.",
                nameof(outputPath));
        }
    }

    /// <summary>Compares two paths once both are absolute and normalised.</summary>
    /// <param name="first">The first path.</param>
    /// <param name="second">The second path.</param>
    /// <returns><see langword="true"/> when both name the same path.</returns>
    /// <remarks>
    /// This compares names, so it cannot see that a link leads to the other file. That case is caught when
    /// the output is opened: it asks for exclusive access to a file the input already holds open.
    /// </remarks>
    private static bool IsSamePath(string first, string second) =>
        string.Equals(
            Path.GetFullPath(first),
            Path.GetFullPath(second),
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal);
}
