using System;
using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The file wrappers clean up after themselves, and only after themselves: a file they could not open is
/// still there, byte for byte, when the exception arrives.
/// </summary>
/// <remarks>
/// The cleanup once deleted <c>outputPath</c> after <i>any</i> failure, a failure to open it included.
/// Encrypting a file onto itself therefore deleted the only copy of the plaintext. Every test here asserts
/// on the content of the surviving file, because the exception alone looked right all along.
/// </remarks>
public sealed class FileWrapperUnopenedOutputTests
{
    public static TheoryData<ContainerMethodKind> Methods()
    {
        TheoryData<ContainerMethodKind> data = [];
        foreach (ContainerMethodKind kind in ContainerMethodHarness.All)
        {
            data.Add(kind);
        }

        return data;
    }

    /// <summary>All fourteen wrappers refuse to work in place, before either file is opened.</summary>
    [Fact]
    public void EveryWrapperRejectsTheSamePathTwice()
    {
        byte[] content = ContainerFixtures.Plaintext(300);

        using TempWorkspace workspace = new();
        string path = workspace.WriteFile("only-copy.bin", content);

        // The same path, spelled so that comparing the two strings would miss it.
        string respelled = Path.Combine(
            Path.GetDirectoryName(path)!, "missing", "..", ".", Path.GetFileName(path));

        int wrappers = 0;
        foreach (Func<string, string, Task> invocation in DataEncryptionFileExtensionsTests.PathInvocations())
        {
            Assert.Equal(
                "outputPath",
                Assert.Throws<ArgumentException>(() => { _ = invocation(path, path); }).ParamName);
            Assert.Equal(
                "outputPath",
                Assert.Throws<ArgumentException>(() => { _ = invocation(path, respelled); }).ParamName);
            wrappers++;
        }

        Assert.Equal(14, wrappers);
        Assert.Equal(content, File.ReadAllBytes(path));
    }

    /// <summary>Windows compares file names without case; elsewhere the two are different files.</summary>
    [Fact]
    public async Task ThePathComparisonFollowsThePlatformsCaseRule()
    {
        byte[] content = ContainerFixtures.Plaintext(300);

        using TempWorkspace workspace = new();
        string path = workspace.WriteFile("name.bin", content);
        string otherCase = workspace.PathFor("NAME.bin");

        if (OperatingSystem.IsWindows())
        {
            Assert.Throws<ArgumentException>(() => { _ = EncryptAsync(ContainerMethodKind.MLKem, path, otherCase); });
        }
        else if (OperatingSystem.IsLinux())
        {
            await EncryptAsync(ContainerMethodKind.MLKem, path, otherCase);
            Assert.True(File.Exists(otherCase));
        }

        Assert.Equal(content, File.ReadAllBytes(path));
    }

    /// <summary>
    /// A link to the input has another name, so only opening it can reveal that both are one file. The input
    /// and the link must both survive, untruncated.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnOutputThatLinksToTheInputIsLeftAlone(ContainerMethodKind kind)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Creating a symbolic link needs a privilege on Windows.");

        byte[] content = ContainerFixtures.Plaintext(300);

        using TempWorkspace workspace = new();
        string path = workspace.WriteFile("only-copy.bin", content);
        string link = workspace.PathFor("link.bin");
        File.CreateSymbolicLink(link, path);

        await Assert.ThrowsAnyAsync<IOException>(() => EncryptAsync(kind, path, link));

        Assert.Equal(content, File.ReadAllBytes(path));
        Assert.True(File.Exists(link));
    }

    /// <summary>An output somebody else holds open belongs to them.</summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnOutputInUseIsLeftAlone(ContainerMethodKind kind)
    {
        byte[] existing = [1, 2, 3, 4];

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", ContainerFixtures.Plaintext(300));
        string outputPath = workspace.WriteFile("in-use.bin", existing);

        using (FileStream holder = new(outputPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            await Assert.ThrowsAnyAsync<IOException>(() => EncryptAsync(kind, plainPath, outputPath));
            Assert.Equal(existing.Length, holder.Length);
        }

        Assert.Equal(existing, File.ReadAllBytes(outputPath));
    }

    /// <summary>
    /// A read-only file is protected on purpose. On Unix the delete would succeed anyway, because it needs
    /// permission on the directory and not on the file.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AReadOnlyOutputIsLeftAlone(ContainerMethodKind kind)
    {
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "A privileged process may write to a read-only file.");

        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(300));
        byte[] existing = [1, 2, 3, 4];

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string outputPath = workspace.WriteFile("read-only.bin", existing);
        File.SetAttributes(outputPath, FileAttributes.ReadOnly);

        try
        {
            await Assert.ThrowsAsync<UnauthorizedAccessException>(
                () => harness.DecryptFileAsync(
                    containerPath, outputPath, null, TestContext.Current.CancellationToken));

            Assert.Equal(existing, File.ReadAllBytes(outputPath));
        }
        finally
        {
            // Windows refuses to delete a read-only file, which would leave the workspace behind.
            if (File.Exists(outputPath))
            {
                File.SetAttributes(outputPath, FileAttributes.Normal);
            }
        }
    }

    private static Task EncryptAsync(ContainerMethodKind kind, string inputPath, string outputPath) =>
        ContainerMethodHarness.For(kind).EncryptFileAsync(
            inputPath, outputPath, Cipher.Aes256Gcm, null, TestContext.Current.CancellationToken);
}
