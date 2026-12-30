using System;
using System.IO;
using System.Threading.Tasks;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Pins the behaviour the documentation of every <c>DecryptAsync</c> warns about: plaintext reaches the output
/// stream before it is authenticated, so the output of a failed decryption must be discarded.
/// </summary>
/// <remarks>
/// These tests do not say that the behaviour is desirable. It follows from streaming a payload whose
/// authentication tag comes last. They are here so that the warning stays true: if one of them fails because
/// the library now withholds unverified data, the documentation has to change with it. That the file wrappers
/// delete such an output is covered by <see cref="FileWrapperCleanupTests"/>.
/// </remarks>
public sealed class UnverifiedPlaintextTests
{
    private const int PlaintextLength = 300_000;

    /// <summary>The five methods.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<ContainerMethodKind> Methods() => [.. ContainerMethodHarness.All];

    /// <summary>A wrong tag is only discovered after the plaintext was written.</summary>
    /// <param name="kind">The method.</param>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AWrongTagIsReportedAfterPlaintextWasWritten(ContainerMethodKind kind)
    {
        byte[] plaintext = FormatTestData.Sequence(0x11, PlaintextLength);

        byte[] written = await DecryptDamagedAsync(kind, plaintext, containerLength => containerLength - 1);

        Assert.NotEmpty(written);
        Assert.Equal(plaintext[..written.Length], written);
    }

    /// <summary>The case that matters to a caller: what was written is not what was encrypted.</summary>
    /// <param name="kind">The method.</param>
    [Theory]
    [MemberData(nameof(Methods))]
    public async Task AModifiedPayloadReachesTheOutputBeforeTheFailure(ContainerMethodKind kind)
    {
        byte[] plaintext = FormatTestData.Sequence(0x11, PlaintextLength);

        byte[] written = await DecryptDamagedAsync(kind, plaintext, _ => ContainerMethodHarness.HeaderLengthOf(kind));

        Assert.NotEmpty(written);
        Assert.NotEqual(plaintext[0], written[0]);
        Assert.Equal(plaintext[1..written.Length], written[1..]);
    }

    /// <summary>Changes one byte of a container, and returns what a failing decryption wrote.</summary>
    private static async Task<byte[]> DecryptDamagedAsync(
        ContainerMethodKind kind,
        byte[] plaintext,
        Func<int, int> offsetOf)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(plaintext);
        byte[] damaged = FormatTestData.WithFlippedBit(container, offsetOf(container.Length) * 8);

        using MemoryStream input = new(damaged, writable: false);
        using MemoryStream output = new();
        await Assert.ThrowsAsync<DataDecryptionException>(() => harness.DecryptAsync(input, output, null));

        return output.ToArray();
    }
}
