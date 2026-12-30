using System;
using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The eight password overloads report an argument mistake at the call itself, never through the returned task,
/// and report the first parameter at fault.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="PasswordArgumentValidationTests"/> awaits every call, so it accepts both a throw and a faulted task.
/// That is how the <see cref="char"/> overloads came to check only the password at the call and everything else
/// later. The assertions here do not await: a call that returns a task fails the test, whatever the task holds.
/// </para>
/// <para>
/// Each step repairs one more argument and leaves <b>all</b> the later ones wrong, which is what shows the order.
/// </para>
/// </remarks>
public sealed class PasswordOverloadValidationTests
{
    [Fact]
    public void Pbkdf2EncryptWithBytes() =>
        AssertEncryptChecks<byte[]>(
            [1], [], ["iterations"],
            (input, output, cipher, password, costs) => new Pbkdf2DataEncryptionService().EncryptAsync(
                input, output, cipher, password, costs[0], null, TestContext.Current.CancellationToken));

    [Fact]
    public void Pbkdf2EncryptWithCharacters() =>
        AssertEncryptChecks<char[]>(
            ['p'], [], ["iterations"],
            (input, output, cipher, password, costs) => new Pbkdf2DataEncryptionService().EncryptAsync(
                input, output, cipher, password, costs[0], null, TestContext.Current.CancellationToken));

    [Fact]
    public void Argon2EncryptWithBytes() =>
        AssertEncryptChecks<byte[]>(
            [1], [], ["iterations", "memorySizeKb", "degreeOfParallelism"],
            (input, output, cipher, password, costs) => new Argon2DataEncryptionService().EncryptAsync(
                input, output, cipher, password, costs[0], costs[1], costs[2], null,
                TestContext.Current.CancellationToken));

    [Fact]
    public void Argon2EncryptWithCharacters() =>
        AssertEncryptChecks<char[]>(
            ['p'], [], ["iterations", "memorySizeKb", "degreeOfParallelism"],
            (input, output, cipher, password, costs) => new Argon2DataEncryptionService().EncryptAsync(
                input, output, cipher, password, costs[0], costs[1], costs[2], null,
                TestContext.Current.CancellationToken));

    [Fact]
    public void Pbkdf2DecryptWithBytes() =>
        AssertDecryptChecks<byte[]>(
            [],
            (input, output, password) => new Pbkdf2DataEncryptionService().DecryptAsync(
                input, output, password, null, null, TestContext.Current.CancellationToken));

    [Fact]
    public void Pbkdf2DecryptWithCharacters() =>
        AssertDecryptChecks<char[]>(
            [],
            (input, output, password) => new Pbkdf2DataEncryptionService().DecryptAsync(
                input, output, password, null, null, TestContext.Current.CancellationToken));

    [Fact]
    public void Argon2DecryptWithBytes() =>
        AssertDecryptChecks<byte[]>(
            [],
            (input, output, password) => new Argon2DataEncryptionService().DecryptAsync(
                input, output, password, null, null, TestContext.Current.CancellationToken));

    [Fact]
    public void Argon2DecryptWithCharacters() =>
        AssertDecryptChecks<char[]>(
            [],
            (input, output, password) => new Argon2DataEncryptionService().DecryptAsync(
                input, output, password, null, null, TestContext.Current.CancellationToken));

    private static void AssertEncryptChecks<TPassword>(
        TPassword password,
        TPassword empty,
        string[] costNames,
        Func<Stream, Stream, Cipher, TPassword, int[], Task> encrypt)
        where TPassword : class
    {
        const Cipher undefined = (Cipher)0x7F;
        using MemoryStream input = new([1, 2, 3], writable: false);
        using MemoryStream output = new();
        int[] costs = new int[costNames.Length];

        AssertThrowsAtTheCall<ArgumentNullException>("input", () => encrypt(null!, null!, undefined, null!, costs));
        AssertThrowsAtTheCall<ArgumentNullException>("output", () => encrypt(input, null!, undefined, null!, costs));
        AssertThrowsAtTheCall<ArgumentOutOfRangeException>("cipher", () => encrypt(input, output, undefined, null!, costs));
        AssertThrowsAtTheCall<ArgumentNullException>("password", () => encrypt(input, output, Cipher.Aes256Gcm, null!, costs));
        AssertThrowsAtTheCall<ArgumentException>("password", () => encrypt(input, output, Cipher.Aes256Gcm, empty, costs));

        for (int i = 0; i < costs.Length; i++)
        {
            AssertThrowsAtTheCall<ArgumentOutOfRangeException>(
                costNames[i], () => encrypt(input, output, Cipher.Aes256Gcm, password, costs));
            costs[i] = 1;
        }

        Assert.Equal(0, input.Position);
        Assert.Equal(0, output.Length);
    }

    private static void AssertDecryptChecks<TPassword>(TPassword empty, Func<Stream, Stream, TPassword, Task> decrypt)
        where TPassword : class
    {
        using MemoryStream input = new([1, 2, 3], writable: false);
        using MemoryStream output = new();

        AssertThrowsAtTheCall<ArgumentNullException>("input", () => decrypt(null!, null!, null!));
        AssertThrowsAtTheCall<ArgumentNullException>("output", () => decrypt(input, null!, null!));
        AssertThrowsAtTheCall<ArgumentNullException>("password", () => decrypt(input, output, null!));
        AssertThrowsAtTheCall<ArgumentException>("password", () => decrypt(input, output, empty));

        Assert.Equal(0, input.Position);
        Assert.Equal(0, output.Length);
    }

    private static void AssertThrowsAtTheCall<TException>(string paramName, Func<Task> call)
        where TException : ArgumentException
    {
        TException exception = Assert.Throws<TException>(() => { _ = call(); });

        Assert.Equal(paramName, exception.ParamName);
    }
}
