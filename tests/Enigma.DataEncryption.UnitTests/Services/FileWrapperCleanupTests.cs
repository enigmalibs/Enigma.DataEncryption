using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Core.Hashing.Hmac;
using Enigma.Core.Symmetric.BlockCiphers;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The no-orphan guarantee of the file wrappers: a failure leaves no output file behind.
/// </summary>
/// <remarks>
/// A decrypt that fails halfway has already written plaintext to disk; leaving it there would turn a wrong
/// password into a partial disclosure of the file it refused to decrypt. Every failure mode below therefore
/// asserts the absence of the output file, not merely the exception. The opposite half — a file the call never
/// opened must survive — is <see cref="FileWrapperUnopenedOutputTests"/>.
/// </remarks>
public sealed class FileWrapperCleanupTests
{
    /// <summary>The five methods.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<ContainerMethodKind> Methods() => [.. ContainerMethodHarness.All];

    /// <summary>
    /// The headline guarantee: a wrong credential leaves nothing on disk. Not an empty file, not a partial
    /// plaintext — nothing.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AFailedDecryptLeavesNoOutputFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(4_096));

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string recoveredPath = workspace.PathFor("recovered.bin");

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => harness.DecryptFileWithWrongCredentialAsync(containerPath, recoveredPath));

        Assert.False(File.Exists(recoveredPath), "The failed decrypt left an output file behind.");
    }

    /// <summary>
    /// And it removes a file that was already there. Overwrite-then-fail is the dangerous ordering: the
    /// caller's previous file is gone either way, so leaving a truncated replacement would be the worst of
    /// both.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AFailedDecryptRemovesAPreExistingOutputFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(512));

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string recoveredPath = workspace.WriteFile("recovered.bin", new byte[64]);

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => harness.DecryptFileWithWrongCredentialAsync(containerPath, recoveredPath));

        Assert.False(File.Exists(recoveredPath));
    }

    /// <summary>
    /// A tampered payload fails at the very end of the stream — after plaintext has already been written to
    /// the output file, which is precisely why the cleanup exists.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task ATamperedPayloadLeavesNoOutputFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(8_192));

        // The last byte of the GCM tag: authentication cannot fail any later than this.
        container[^1] ^= 0x01;

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string recoveredPath = workspace.PathFor("recovered.bin");

        await Assert.ThrowsAsync<DataDecryptionException>(
            () => FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath));

        Assert.False(File.Exists(recoveredPath));
    }

    /// <summary>A file that is not a container at all fails as a format error, and cleans up too.</summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task ANonContainerInputLeavesNoOutputFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("not-a-container.enc", ContainerFixtures.Plaintext(200));
        string recoveredPath = workspace.PathFor("recovered.bin");

        await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath));

        Assert.False(File.Exists(recoveredPath));
    }

    /// <summary>Cancellation is a failure like any other, and the plan calls it out by name.</summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task ACancelledOperationLeavesNoOutputFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", ContainerFixtures.Plaintext(512));
        string containerPath = workspace.PathFor("container.enc");

        using CancellationTokenSource cancelled = new();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => harness.EncryptFileAsync(plainPath, containerPath, Cipher.Aes256Gcm, null, cancelled.Token));

        Assert.False(File.Exists(containerPath));
    }

    /// <summary>
    /// A missing input file fails before any output exists — and must not delete an unrelated file that
    /// happens to sit at <c>outputPath</c>. The cleanup exists to remove what the operation itself wrote,
    /// not to reach for a file it never opened.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AMissingInputFileLeavesAPreExistingOutputFileAlone(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] bystander = [1, 2, 3, 4];

        using TempWorkspace workspace = new();
        string missingPath = workspace.PathFor("does-not-exist.bin");
        string outputPath = workspace.WriteFile("bystander.bin", bystander);

        await Assert.ThrowsAnyAsync<IOException>(
            () => FileWrapperCalls.EncryptFileAsync(harness, missingPath, outputPath));

        Assert.True(File.Exists(outputPath));
        Assert.Equal(bystander, File.ReadAllBytes(outputPath));
    }

    /// <summary>
    /// When the cleanup delete itself fails, the <i>original</i> exception is what propagates. The delete is
    /// best-effort by contract, and "could not delete the partial output" would replace the real reason the
    /// operation failed with a symptom of the attempt to tidy up after it.
    /// </summary>
    /// <remarks>
    /// Forcing a delete to fail means taking write permission off the containing directory, which only Unix
    /// file modes let a test do reliably — a Windows equivalent would need a second process or a share-mode
    /// trick, and would prove the same thing. The permission is removed from inside a progress callback, so
    /// it happens while the output file exists and its handle is still open; an already-open handle is
    /// unaffected by the directory's mode, so the write still completes and only the delete is blocked.
    /// </remarks>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task ADeleteFailureDoesNotMaskTheOriginalException(ContainerMethodKind kind)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes are how this test blocks the delete; Windows needs another lever.");
            return;
        }

        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(64_000));
        container[^1] ^= 0x01;

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string outputDirectory = workspace.PathFor("locked");
        Directory.CreateDirectory(outputDirectory);
        string recoveredPath = Path.Combine(outputDirectory, "recovered.bin");

        UnixFileMode original = File.GetUnixFileMode(outputDirectory);

        // The guard is repeated inside the callback because the platform analyzer reasons per method body
        // and cannot see the early return above from within a lambda.
        IProgress<int> lockTheDirectory = new SynchronousProgress(_ =>
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(outputDirectory, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            }
        });

        try
        {
            // The tampered payload fails authentication; the cleanup then cannot remove the file.
            await Assert.ThrowsAsync<DataDecryptionException>(
                () => harness.DecryptFileAsync(
                    containerPath, recoveredPath, lockTheDirectory, TestContext.Current.CancellationToken));

            // The delete really was blocked — so the swallowed failure was exercised, not merely hoped for.
            Assert.True(File.Exists(recoveredPath));
        }
        finally
        {
            File.SetUnixFileMode(outputDirectory, original);
        }
    }

    /// <summary>
    /// An <see cref="IProgress{T}"/> that runs its callback inline on the reporting thread, so a test can act
    /// at a chosen point <i>during</i> an operation rather than after it.
    /// </summary>
    /// <param name="onReport">What to do on each report.</param>
    private sealed class SynchronousProgress(Action<int> onReport) : IProgress<int>
    {
        public void Report(int value) => onReport(value);
    }
}
