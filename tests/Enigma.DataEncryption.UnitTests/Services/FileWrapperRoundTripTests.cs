using System;
using System.IO;
using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.Core.Asymmetric.PublicKey;
using Enigma.Core.Hashing.Hmac;
using Enigma.Core.KeyDerivation;
using Enigma.Core.Symmetric.BlockCiphers;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The fourteen file wrappers, against real files, when all goes well: they round-trip, interoperate with the
/// stream overloads, overwrite an existing output and report progress.
/// </summary>
/// <remarks>
/// These have to touch the filesystem: <c>FileMode.Create</c> is a statement about files, and a stream double
/// cannot stand in for it. Each test gets its own <see cref="TempWorkspace"/>.
/// </remarks>
public sealed class FileWrapperRoundTripTests
{
    /// <summary>The five methods.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<ContainerMethodKind> Methods() => [.. ContainerMethodHarness.All];

    /// <summary>Every method against every cipher.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<ContainerMethodKind, Cipher> MethodsAndCiphers()
    {
        TheoryData<ContainerMethodKind, Cipher> data = [];
        foreach (ContainerMethodKind kind in ContainerMethodHarness.All)
        {
            foreach (Cipher cipher in ContainerMethodHarness.AllCiphers)
            {
                data.Add(kind, cipher);
            }
        }

        return data;
    }

    // --- Round-trip -------------------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(MethodsAndCiphers))]
    public async Task AFileRoundTripsThroughTheWrappers(ContainerMethodKind kind, Cipher cipher)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(1_024);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await FileWrapperCalls.EncryptFileAsync(harness, plainPath, containerPath, cipher);
        await FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));

        // The container on disk is the real thing, header and payload both.
        Assert.Equal(
            harness.HeaderLength + plaintext.Length + (DataEncryptionDefaults.GcmMacSizeBits / 8),
            new FileInfo(containerPath).Length);
    }

    /// <summary>An empty input file is a valid payload, exactly as it is through the stream overloads.</summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnEmptyFileRoundTrips(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", []);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await FileWrapperCalls.EncryptFileAsync(harness, plainPath, containerPath);
        await FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath);

        Assert.Empty(File.ReadAllBytes(recoveredPath));
    }

    /// <summary>
    /// The container a wrapper writes is byte-compatible with the stream overloads — the wrappers add file
    /// handling, not a second format.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AContainerWrittenToAFileDecryptsThroughTheStreamOverloads(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(300);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");

        await FileWrapperCalls.EncryptFileAsync(harness, plainPath, containerPath);

        byte[] recovered = await harness.DecryptToBytesAsync(File.ReadAllBytes(containerPath));

        Assert.Equal(plaintext, recovered);
    }

    /// <summary>And the reverse: a container the stream overloads produced is decrypted from a file.</summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AContainerWrittenByTheStreamOverloadsDecryptsFromAFile(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(300);
        byte[] container = await harness.EncryptToBytesAsync(plaintext);

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string recoveredPath = workspace.PathFor("recovered.bin");

        await FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));
    }

    /// <summary>
    /// The <c>char[]</c> password wrappers reach the same plaintext as the <c>byte[]</c> ones and leave the
    /// caller's array alone — the promise their XML docs make.
    /// </summary>
    [Theory]
    [InlineData(PasswordMethod.Pbkdf2)]
    [InlineData(PasswordMethod.Argon2)]
    public async Task ThePasswordCharOverloadsRoundTripWithoutMutatingTheCallersArray(PasswordMethod method)
    {
        byte[] plaintext = ContainerFixtures.Plaintext(200);
        char[] password = PasswordTestData.PasswordChars();
        char[] expected = PasswordTestData.PasswordChars();

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        if (method == PasswordMethod.Pbkdf2)
        {
            IPbkdf2DataEncryptionService service = new Pbkdf2DataEncryptionService(
                new BlockCipherServiceFactory(), new Pbkdf2ServiceFactory(), new HmacServiceFactory());

            await service.EncryptFileAsync(
                plainPath, containerPath, Cipher.Aes256Gcm, password,
                ContainerMethodHarness.Pbkdf2Iterations,
                cancellationToken: TestContext.Current.CancellationToken);
            await service.DecryptFileAsync(
                containerPath, recoveredPath, password,
                cancellationToken: TestContext.Current.CancellationToken);
        }
        else
        {
            IArgon2DataEncryptionService service = new Argon2DataEncryptionService(
                new BlockCipherServiceFactory(), new Argon2ServiceFactory(), new HmacServiceFactory());

            await service.EncryptFileAsync(
                plainPath, containerPath, Cipher.Aes256Gcm, password,
                ContainerMethodHarness.Argon2Iterations, ContainerMethodHarness.Argon2MemorySizeKb,
                ContainerMethodHarness.Argon2DegreeOfParallelism,
                cancellationToken: TestContext.Current.CancellationToken);
            await service.DecryptFileAsync(
                containerPath, recoveredPath, password,
                cancellationToken: TestContext.Current.CancellationToken);
        }

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));
        Assert.Equal(expected, password);
    }

    /// <summary>The RSA wrapper reads an encrypted private-key PEM when given its passphrase.</summary>
    [Fact]
    public async Task TheRsaWrapperAcceptsAnEncryptedPrivateKeyPem()
    {
        IRsaDataEncryptionService service = RsaTestData.Service();
        byte[] plaintext = ContainerFixtures.Plaintext(128);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await service.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, RsaTestData.GoldenPublicKeyPem(),
            cancellationToken: TestContext.Current.CancellationToken);
        await service.DecryptFileAsync(
            containerPath, recoveredPath, RsaTestData.GoldenEncryptedPrivateKeyPem(),
            RsaTestData.GoldenPemPassphraseChars(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));
    }

    /// <summary>
    /// The RSA wrapper honours the OAEP hash it is given, records it in the header, and round-trips through
    /// a <c>DecryptFileAsync</c> that takes no hash of its own — the hash comes from the file.
    /// </summary>
    [Theory]
    [InlineData(RsaOaepHash.Sha256, 0x02)]
    [InlineData(RsaOaepHash.Sha384, 0x03)]
    [InlineData(RsaOaepHash.Sha512, 0x04)]
    public async Task TheRsaWrapperHonoursTheOaepHash(RsaOaepHash oaepHash, byte expectedWireByte)
    {
        IRsaDataEncryptionService service = RsaTestData.Service();
        byte[] plaintext = ContainerFixtures.Plaintext(200);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await service.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, RsaTestData.GoldenPublicKeyPem(), oaepHash,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expectedWireByte, File.ReadAllBytes(containerPath)[RsaTestData.OaepHashOffset]);

        await service.DecryptFileAsync(
            containerPath, recoveredPath, RsaTestData.GoldenPrivateKeyPem(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));
    }

    /// <summary>
    /// Omitting the argument selects SHA-256 — so a caller written before the parameter existed keeps
    /// producing the same containers.
    /// </summary>
    [Fact]
    public async Task TheRsaWrapperDefaultsToSha256()
    {
        IRsaDataEncryptionService service = RsaTestData.Service();

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", ContainerFixtures.Plaintext(64));
        string containerPath = workspace.PathFor("container.enc");

        await service.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, RsaTestData.GoldenPublicKeyPem(),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(0x02, File.ReadAllBytes(containerPath)[RsaTestData.OaepHashOffset]);
    }

    /// <summary>
    /// A wrap that fails because the key is too small for the hash still deletes the partial output — the
    /// cleanup path, reached through an <see cref="ArgumentException"/> raised inside the operation rather
    /// than by the extension's own validation.
    /// </summary>
    [Fact]
    public async Task ATooSmallKeyLeavesNoOutputFileBehind()
    {
        IRsaDataEncryptionService service = RsaTestData.Service();
        (string publicKeyPem, _) = RsaKeyPems.GenerateWeak(1024);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", ContainerFixtures.Plaintext(64));
        string containerPath = workspace.PathFor("container.enc");

        await Assert.ThrowsAsync<ArgumentException>(
            () => service.EncryptFileAsync(
                plainPath, containerPath, Cipher.Aes256Gcm, publicKeyPem, RsaOaepHash.Sha512,
                cancellationToken: TestContext.Current.CancellationToken));

        Assert.False(File.Exists(containerPath), "The partial output file survived a failed wrap.");
    }

    /// <summary>The ML-KEM wrapper honours the parameter set it is given, and records it in the header.</summary>
    [Theory]
    [InlineData(MLKemParameterSet.MLKem512, "512")]
    [InlineData(MLKemParameterSet.MLKem1024, "1024")]
    public async Task TheMLKemWrapperHonoursTheParameterSet(MLKemParameterSet parameterSet, string slug)
    {
        IMLKemDataEncryptionService service = MLKemTestData.Service();
        byte[] plaintext = ContainerFixtures.Plaintext(64);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await service.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, MLKemTestData.GoldenPublicKey(slug), parameterSet,
            cancellationToken: TestContext.Current.CancellationToken);
        await service.DecryptFileAsync(
            containerPath, recoveredPath, MLKemTestData.GoldenPrivateKey(slug),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));

        byte[] container = File.ReadAllBytes(containerPath);
        Assert.Equal(MLKemTestData.WireByteOf(parameterSet), container[MLKemTestData.ParameterSetOffset]);
    }

    /// <summary>
    /// The hybrid wrapper honours the parameter set it is given, records it in the header, and needs
    /// <b>both</b> credentials on the way back — the only wrapper pair that takes two.
    /// </summary>
    [Theory]
    [InlineData(MLKemParameterSet.MLKem512, "512")]
    [InlineData(MLKemParameterSet.MLKem1024, "1024")]
    public async Task TheHybridWrapperHonoursTheParameterSetAndNeedsBothKeys(
        MLKemParameterSet parameterSet,
        string slug)
    {
        IHybridDataEncryptionService service = HybridTestData.Service();
        byte[] plaintext = ContainerFixtures.Plaintext(64);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await service.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, RsaTestData.GoldenPublicKeyPem(),
            MLKemTestData.GoldenPublicKey(slug), parameterSet,
            cancellationToken: TestContext.Current.CancellationToken);
        await service.DecryptFileAsync(
            containerPath, recoveredPath, RsaTestData.GoldenPrivateKeyPem(),
            MLKemTestData.GoldenPrivateKey(slug),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));

        byte[] container = File.ReadAllBytes(containerPath);
        Assert.Equal(
            MLKemTestData.WireByteOf(parameterSet), container[HybridTestData.ParameterSetOffset]);

        // An encrypted RSA PEM works through the wrapper too, given its passphrase.
        string viaEncryptedPem = workspace.PathFor("via-encrypted-pem.bin");
        await service.DecryptFileAsync(
            containerPath, viaEncryptedPem, RsaTestData.GoldenEncryptedPrivateKeyPem(),
            MLKemTestData.GoldenPrivateKey(slug), RsaTestData.GoldenPemPassphraseChars(),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(plaintext, File.ReadAllBytes(viaEncryptedPem));
    }

    // --- Overwrite semantics ----------------------------------------------------------------------------

    /// <summary>
    /// <c>FileMode.Create</c>: an existing output file is replaced, not appended to and not refused. The
    /// pre-existing content is deliberately longer than the result, so a file merely written over would
    /// leave a recognisable tail behind.
    /// </summary>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnExistingOutputFileIsOverwrittenOnEncrypt(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(64);

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.WriteFile("container.enc", new byte[8_192]);

        await FileWrapperCalls.EncryptFileAsync(harness, plainPath, containerPath);

        Assert.Equal(
            harness.HeaderLength + plaintext.Length + (DataEncryptionDefaults.GcmMacSizeBits / 8),
            new FileInfo(containerPath).Length);
        Assert.Equal(plaintext, await harness.DecryptToBytesAsync(File.ReadAllBytes(containerPath)));
    }

    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AnExistingOutputFileIsOverwrittenOnDecrypt(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(64);
        byte[] container = await harness.EncryptToBytesAsync(plaintext);

        using TempWorkspace workspace = new();
        string containerPath = workspace.WriteFile("container.enc", container);
        string recoveredPath = workspace.WriteFile("recovered.bin", new byte[8_192]);

        await FileWrapperCalls.DecryptFileAsync(harness, containerPath, recoveredPath);

        Assert.Equal(plaintext, File.ReadAllBytes(recoveredPath));
    }

    // --- Progress ---------------------------------------------------------------------------------------

    /// <summary>
    /// Progress passes through the wrappers untouched: the reported increments sum to the payload byte
    /// count, and the header's bytes are not among them.
    /// </summary>
    /// <remarks>
    /// Enigma.Core reports <b>increments</b> — the size of each chunk it processed — rather than a running
    /// total, which is why the assertion is on <see cref="ProgressCollector.Total"/>. The collector records
    /// synchronously on the reporting thread; <see cref="Progress{T}"/> would post its callbacks through a
    /// synchronization context and race the assertion against the last report.
    /// </remarks>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task ProgressCountsPayloadBytesOnly(ContainerMethodKind kind)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] plaintext = ContainerFixtures.Plaintext(20_000);
        ProgressCollector encryptProgress = new();
        ProgressCollector decryptProgress = new();

        using TempWorkspace workspace = new();
        string plainPath = workspace.WriteFile("plain.bin", plaintext);
        string containerPath = workspace.PathFor("container.enc");
        string recoveredPath = workspace.PathFor("recovered.bin");

        await harness.EncryptFileAsync(
            plainPath, containerPath, Cipher.Aes256Gcm, encryptProgress,
            TestContext.Current.CancellationToken);
        await harness.DecryptFileAsync(
            containerPath, recoveredPath, decryptProgress, TestContext.Current.CancellationToken);

        // Exactly the payload: not one header byte more, in either direction.
        Assert.Equal(plaintext.Length, encryptProgress.Total);
        Assert.Equal(plaintext.Length, decryptProgress.Total);
        Assert.NotEmpty(encryptProgress.Values);
        Assert.NotEmpty(decryptProgress.Values);
        Assert.All(encryptProgress.Values, value => Assert.True(value > 0, "A progress increment was not positive."));
    }
}
