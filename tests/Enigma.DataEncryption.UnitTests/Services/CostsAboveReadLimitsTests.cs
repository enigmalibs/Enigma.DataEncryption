using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Enigma.Core.Hashing.Hmac;
using Enigma.Core.KeyDerivation;
using Enigma.Core.Symmetric.BlockCiphers;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Encryption accepts costs that the default read limits refuse. The documentation says so for each cost and
/// gives the way out, wider limits; these tests hold both statements to be true.
/// </summary>
/// <remarks>
/// The key derivation is replaced by a hash. The subject is the bound on a header field, and deriving a key with
/// ten million iterations or more than 1 GiB of memory would add nothing but time.
/// </remarks>
public sealed class CostsAboveReadLimitsTests
{
    private static readonly byte[] _password = [1, 2, 3];
    private static readonly byte[] _plaintext = [.. Enumerable.Range(0, 100).Select(i => (byte)i)];

    [Fact]
    public async Task Pbkdf2Iterations()
    {
        Pbkdf2DataEncryptionService service = new(new BlockCipherServiceFactory(), new InstantKdf(), new HmacServiceFactory());
        int above = DataEncryptionLimits.Default.MaxPbkdf2Iterations + 1;

        await AssertNeedsWiderLimitsAsync(
            (input, output) => service.EncryptAsync(
                input, output, Cipher.Aes256Gcm, _password, above, null, TestContext.Current.CancellationToken),
            (input, output, limits) => service.DecryptAsync(
                input, output, _password, limits, null, TestContext.Current.CancellationToken),
            new DataEncryptionLimits { MaxPbkdf2Iterations = above });
    }

    [Fact]
    public Task Argon2Iterations()
    {
        int above = DataEncryptionLimits.Default.MaxArgon2Iterations + 1;

        return AssertArgon2NeedsWiderLimitsAsync(above, 1_024, 1, new DataEncryptionLimits { MaxArgon2Iterations = above });
    }

    [Fact]
    public Task Argon2MemorySize()
    {
        int above = DataEncryptionLimits.Default.MaxArgon2MemorySizeKb + 1;

        return AssertArgon2NeedsWiderLimitsAsync(1, above, 1, new DataEncryptionLimits { MaxArgon2MemorySizeKb = above });
    }

    [Fact]
    public Task Argon2DegreeOfParallelism()
    {
        int above = DataEncryptionLimits.Default.MaxArgon2DegreeOfParallelism + 1;

        return AssertArgon2NeedsWiderLimitsAsync(
            1, 1_024, above, new DataEncryptionLimits { MaxArgon2DegreeOfParallelism = above });
    }

    private static Task AssertArgon2NeedsWiderLimitsAsync(
        int iterations,
        int memorySizeKb,
        int degreeOfParallelism,
        DataEncryptionLimits wider)
    {
        Argon2DataEncryptionService service = new(new BlockCipherServiceFactory(), new InstantKdf(), new HmacServiceFactory());

        return AssertNeedsWiderLimitsAsync(
            (input, output) => service.EncryptAsync(
                input, output, Cipher.Aes256Gcm, _password, iterations, memorySizeKb, degreeOfParallelism, null,
                TestContext.Current.CancellationToken),
            (input, output, limits) => service.DecryptAsync(
                input, output, _password, limits, null, TestContext.Current.CancellationToken),
            wider);
    }

    private static async Task AssertNeedsWiderLimitsAsync(
        Func<Stream, Stream, Task> encrypt,
        Func<Stream, Stream, DataEncryptionLimits?, Task> decrypt,
        DataEncryptionLimits wider)
    {
        using MemoryStream input = new(_plaintext, writable: false);
        using MemoryStream container = new();
        await encrypt(input, container);

        container.Position = 0;
        using MemoryStream refused = new();
        await Assert.ThrowsAsync<DataEncryptionFormatException>(() => decrypt(container, refused, null));
        Assert.Equal(0, refused.Length);

        container.Position = 0;
        using MemoryStream recovered = new();
        await decrypt(container, recovered, wider);
        Assert.Equal(_plaintext, recovered.ToArray());
    }

    private sealed class InstantKdf : IPbkdf2ServiceFactory, IPbkdf2Service, IArgon2ServiceFactory, IArgon2Service
    {
        public IPbkdf2Service CreatePbkdf2Service() => this;

        public IArgon2Service CreateArgon2Service() => this;

        public byte[] DeriveKey(byte[] password, byte[] salt, int iterations, int keySizeBytes, Pbkdf2Prf prf) =>
            Derive(password, salt);

        public byte[] DeriveKey(
            byte[] password,
            byte[] salt,
            int iterations,
            int memorySizeKb,
            int degreeOfParallelism,
            int keySizeBytes,
            Argon2Variant variant,
            Argon2Version version) => Derive(password, salt);

        private static byte[] Derive(byte[] password, byte[] salt) => SHA256.HashData([.. password, .. salt]);
    }
}
