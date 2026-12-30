using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The argument checks of the fourteen file wrappers: synchronous, in the wrappers' own parameter names, and
/// before either file is touched.
/// </summary>
public sealed class FileWrapperArgumentTests
{
    /// <summary>The five methods.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<ContainerMethodKind> Methods() => [.. ContainerMethodHarness.All];

    /// <summary>
    /// A rejected argument never touches the filesystem. Since the output is opened
    /// <c>FileMode.Create</c>, validating after opening would truncate the caller's existing file only to
    /// delete it again — so the validation runs first, and this is the test that says so.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnEmptyCredentialIsRejectedWithoutTouchingEitherFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(64));
        byte[] existing = [9, 9, 9];

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string existingPath = workspace.WriteFile("recovered.bin", existing);

        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => harness.DecryptFileWithEmptyCredentialAsync(containerPath, existingPath));

        // Neither created nor truncated.
        Assert.Equal(existing, File.ReadAllBytes(existingPath));
    }

    /// <summary>
    /// Every wrapper rejects a null receiver — and does so <b>synchronously</b>, the convention the stream
    /// overloads follow, so an argument mistake faults the call rather than the returned task.
    /// </summary>
    [Fact]
    public void EveryWrapperRejectsANullReceiverSynchronously()
    {
        foreach (Func<Task> invocation in FileWrapperCalls.NullReceiverInvocations())
        {
            Assert.Throws<ArgumentNullException>(() => { _ = invocation(); });
        }
    }

    [Fact]
    public void EveryWrapperRejectsNullAndEmptyPathsSynchronously()
    {
        foreach (Func<string, string, Task> invocation in FileWrapperCalls.PathInvocations())
        {
            Assert.Equal(
                "inputPath",
                Assert.Throws<ArgumentNullException>(() => { _ = invocation(null!, "out"); }).ParamName);
            Assert.Equal(
                "outputPath",
                Assert.Throws<ArgumentNullException>(() => { _ = invocation("in", null!); }).ParamName);
            Assert.Equal(
                "inputPath",
                Assert.Throws<ArgumentException>(() => { _ = invocation(string.Empty, "out"); }).ParamName);
            Assert.Equal(
                "outputPath",
                Assert.Throws<ArgumentException>(() => { _ = invocation("in", string.Empty); }).ParamName);
        }
    }

    [Fact]
    public void TheEncryptWrappersRejectAnUndefinedCipher()
    {
        IPbkdf2DataEncryptionService pbkdf2 = new Pbkdf2DataEncryptionService();
        IArgon2DataEncryptionService argon2 = new Argon2DataEncryptionService();
        IRsaDataEncryptionService rsa = new RsaDataEncryptionService();
        IMLKemDataEncryptionService kem = new MLKemDataEncryptionService();
        IHybridDataEncryptionService hybrid = new HybridDataEncryptionService();
        const Cipher undefined = (Cipher)0x7F;
        byte[] password = PasswordTestData.PasswordBytes();

        Assert.Equal(
            "cipher",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = pbkdf2.EncryptFileAsync("in", "out", undefined, password,
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            _ = argon2.EncryptFileAsync("in", "out", undefined, password,
                cancellationToken: CancellationToken.None);
        });

        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            _ = rsa.EncryptFileAsync("in", "out", undefined, RsaTestData.GoldenPublicKeyPem(),
                cancellationToken: CancellationToken.None);
        });

        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            _ = kem.EncryptFileAsync("in", "out", undefined, MLKemTestData.GoldenPublicKey("512"),
                cancellationToken: CancellationToken.None);
        });

        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            _ = hybrid.EncryptFileAsync("in", "out", undefined, RsaTestData.GoldenPublicKeyPem(),
                MLKemTestData.GoldenPublicKey("512"), cancellationToken: CancellationToken.None);
        });
    }

    /// <summary>
    /// The cost parameters are bounded by the wrappers too. The stream overloads reject a non-positive cost
    /// with <see cref="ArgumentOutOfRangeException"/>; a wrapper that only forwarded would have opened —
    /// and so truncated — the output file first.
    /// </summary>
    [Fact]
    public void TheCostParametersAreBoundedByTheWrappersToo()
    {
        IPbkdf2DataEncryptionService pbkdf2 = new Pbkdf2DataEncryptionService();
        IArgon2DataEncryptionService argon2 = new Argon2DataEncryptionService();
        byte[] password = PasswordTestData.PasswordBytes();

        Assert.Equal(
            "iterations",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = pbkdf2.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, 0,
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "iterations",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = argon2.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, 0, 1_024, 1,
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "memorySizeKb",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = argon2.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, 1, 0, 1,
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "degreeOfParallelism",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = argon2.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, 1, 1_024, 0,
                    cancellationToken: CancellationToken.None);
            }).ParamName);
    }

    [Fact]
    public void TheMLKemWrapperRejectsAnUndefinedParameterSet()
    {
        IMLKemDataEncryptionService kem = new MLKemDataEncryptionService();

        Assert.Equal(
            "parameterSet",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = kem.EncryptFileAsync(
                    "in", "out", Cipher.Aes256Gcm, MLKemTestData.GoldenPublicKey("512"),
                    (MLKemParameterSet)0x40, cancellationToken: CancellationToken.None);
            }).ParamName);
    }

    [Fact]
    public void TheHybridWrapperRejectsAnUndefinedParameterSet()
    {
        IHybridDataEncryptionService hybrid = new HybridDataEncryptionService();

        Assert.Equal(
            "parameterSet",
            Assert.Throws<ArgumentOutOfRangeException>(() =>
            {
                _ = hybrid.EncryptFileAsync(
                    "in", "out", Cipher.Aes256Gcm, RsaTestData.GoldenPublicKeyPem(),
                    MLKemTestData.GoldenPublicKey("512"), (MLKemParameterSet)0x40,
                    cancellationToken: CancellationToken.None);
            }).ParamName);
    }

    /// <summary>
    /// The hybrid wrapper validates <b>both</b> credentials before either file is opened, and names whichever
    /// one is at fault — the only wrapper pair where a caller can get one of two keys wrong.
    /// </summary>
    [Fact]
    public void TheHybridWrapperRejectsEitherEmptyCredential()
    {
        IHybridDataEncryptionService hybrid = new HybridDataEncryptionService();
        byte[] kemKey = MLKemTestData.GoldenPublicKey("512");
        string rsaPem = RsaTestData.GoldenPublicKeyPem();

        Assert.Equal(
            "rsaPublicKeyPem",
            Assert.Throws<ArgumentException>(() =>
            {
                _ = hybrid.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, string.Empty, kemKey,
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "mlKemPublicKey",
            Assert.Throws<ArgumentException>(() =>
            {
                _ = hybrid.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, rsaPem, [],
                    cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "rsaPrivateKeyPem",
            Assert.Throws<ArgumentException>(() =>
            {
                _ = hybrid.DecryptFileAsync("in", "out", string.Empty,
                    MLKemTestData.GoldenPrivateKey("512"), cancellationToken: CancellationToken.None);
            }).ParamName);

        Assert.Equal(
            "mlKemPrivateKey",
            Assert.Throws<ArgumentException>(() =>
            {
                _ = hybrid.DecryptFileAsync("in", "out", RsaTestData.GoldenPrivateKeyPem(), [],
                    cancellationToken: CancellationToken.None);
            }).ParamName);
    }
}
