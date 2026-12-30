using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// A stream that fails is not a malformed container. Whatever the caller's stream throws while the header is
/// read reaches the caller as the same instance.
/// </summary>
/// <remarks>
/// Enigma.Core reports a short read as an <see cref="IOException"/> and a length out of range as an
/// <see cref="InvalidOperationException"/>, and the header reader turns both into a
/// <see cref="DataEncryptionFormatException"/>. It used to go by the type alone, so a lost connection was
/// reported as a corrupt file. The truncation suites cover the other half: a stream that merely ends is still
/// a format error.
/// </remarks>
public sealed class InputStreamFailureTests
{
    /// <summary>Every method, failing in the common prefix, in the body, and at the last header byte.</summary>
    public static TheoryData<ContainerMethodKind, int> FailurePoints()
    {
        TheoryData<ContainerMethodKind, int> data = [];
        foreach (ContainerMethodKind kind in ContainerMethodHarness.All)
        {
            foreach (int offset in new[] { 0, 3, 20, ContainerMethodHarness.HeaderLengthOf(kind) - 1 })
            {
                data.Add(kind, offset);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(FailurePoints))]
    public async Task AnIoFailureInTheHeaderPropagatesUnchanged(ContainerMethodKind kind, int failAt)
    {
        IOException failure = new("The connection was lost.");

        Assert.Same(failure, await DecryptFailureAsync(kind, failAt, failure));
        Assert.Same(failure, await InspectFailureAsync(kind, failAt, failure));
    }

    /// <summary>
    /// <see cref="ObjectDisposedException"/> derives from <see cref="InvalidOperationException"/>, so it used
    /// to be reported as a bad length field.
    /// </summary>
    [Theory]
    [MemberData(nameof(FailurePoints))]
    public async Task ADisposedStreamIsReportedAsSuch(ContainerMethodKind kind, int failAt)
    {
        ObjectDisposedException failure = new("network stream");

        Assert.Same(failure, await DecryptFailureAsync(kind, failAt, failure));
        Assert.Same(failure, await InspectFailureAsync(kind, failAt, failure));
    }

    /// <summary>A failure inside the payload was never translated, and still is not.</summary>
    [Theory]
    [InlineData(ContainerMethodKind.Pbkdf2)]
    [InlineData(ContainerMethodKind.Argon2)]
    [InlineData(ContainerMethodKind.Rsa)]
    [InlineData(ContainerMethodKind.MLKem)]
    [InlineData(ContainerMethodKind.Hybrid)]
    public async Task AnIoFailureInThePayloadPropagatesUnchanged(ContainerMethodKind kind)
    {
        IOException failure = new("The connection was lost.");

        Assert.Same(
            failure,
            await DecryptFailureAsync(kind, ContainerMethodHarness.HeaderLengthOf(kind) + 10, failure));
    }

    private static async Task<Exception?> DecryptFailureAsync(ContainerMethodKind kind, int failAt, Exception failure)
    {
        ContainerMethodHarness harness = ContainerMethodHarness.For(kind);
        byte[] container = await harness.EncryptToBytesAsync(ContainerFixtures.Plaintext(200));

        using FailingStream input = new(container, failAt, failure);
        using MemoryStream output = new();

        return await Record.ExceptionAsync(
            () => harness.DecryptAsync(input, output, null, null, TestContext.Current.CancellationToken));
    }

    private static async Task<Exception?> InspectFailureAsync(ContainerMethodKind kind, int failAt, Exception failure)
    {
        byte[] container = await ContainerMethodHarness.For(kind)
            .EncryptToBytesAsync(ContainerFixtures.Plaintext(200));

        using FailingStream input = new(container, failAt, failure);

        return await Record.ExceptionAsync(
            () => new EncryptedDataInspector().ReadHeaderAsync(
                input, cancellationToken: TestContext.Current.CancellationToken));
    }

    /// <summary>Yields its content up to a position, then throws the given exception on every read.</summary>
    /// <param name="content">The bytes to yield.</param>
    /// <param name="failAt">How many of them are readable.</param>
    /// <param name="failure">What to throw after that.</param>
    private sealed class FailingStream(byte[] content, int failAt, Exception failure) : Stream
    {
        private int _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count > 0 && _position >= failAt)
            {
                throw failure;
            }

            int read = Math.Min(count, failAt - _position);
            Array.Copy(content, _position, buffer, offset, read);
            _position += read;
            return read;
        }

        public override Task<int> ReadAsync(
            byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.Run(() => Read(buffer, offset, count), cancellationToken);

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] chunk = new byte[buffer.Length];
            int read = await ReadAsync(chunk, 0, chunk.Length, cancellationToken);
            chunk.AsMemory(0, read).CopyTo(buffer);
            return read;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
