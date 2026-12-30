using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Damages a container in every way a sweep can enumerate, and asserts that each damaged copy is
/// <b>rejected</b> with one of the two container exceptions.
/// </summary>
/// <remarks>
/// <para>
/// <b>A candidate that decrypts is a failure.</b> That sounds obvious, and is the reason this class exists:
/// the four sweeps used to catch the two documented exceptions and to accept every other outcome that threw
/// nothing. A regression that let tampering pass would have left them green.
/// </para>
/// <para>
/// Two candidates are not damaged at all, and are why the sweeps could not simply assert before: overwriting
/// a byte with the value it already has, and "truncating" to the full length. The first is left out. The
/// second is asserted to decrypt, which also proves that the credential is right and that the rejections are
/// about the damage.
/// </para>
/// <para>
/// The candidates are independent and the services are safe for concurrent use, so a few are checked at a
/// time. Every candidate is still checked, and all failures are reported together.
/// </para>
/// </remarks>
internal static class CorruptionSweep
{
    /// <summary>How many candidates are decrypted at a time, alongside xUnit's own parallelism.</summary>
    internal static int Workers => Math.Clamp(Environment.ProcessorCount / 2, 1, 8);

    /// <summary>
    /// Overwrites every byte with <c>0x00</c> and with <c>0xFF</c>, and truncates to every shorter length.
    /// </summary>
    /// <param name="container">An intact container.</param>
    /// <returns>Each damaged copy with a description of the damage. None equals <paramref name="container"/>.</returns>
    internal static IEnumerable<(string Damage, byte[] Candidate)> Candidates(byte[] container)
    {
        for (int offset = 0; offset < container.Length; offset++)
        {
            foreach (byte value in new byte[] { 0x00, 0xFF })
            {
                if (container[offset] != value)
                {
                    yield return (
                        $"byte {offset} set to 0x{value:X2}",
                        FormatTestData.WithByteAt(container, offset, value));
                }
            }
        }

        for (int length = 0; length < container.Length; length++)
        {
            yield return ($"truncated to {length} bytes", container[..length]);
        }
    }

    /// <summary>Flips one bit in every byte of the header.</summary>
    /// <param name="container">An intact container.</param>
    /// <param name="headerLength">The length of its header, in bytes.</param>
    /// <returns>One damaged copy per header byte, with a description of the damage.</returns>
    internal static IEnumerable<(string Damage, byte[] Candidate)> HeaderEdits(byte[] container, int headerLength)
    {
        for (int offset = 0; offset < headerLength; offset++)
        {
            yield return ($"one bit flipped in header byte {offset}", FormatTestData.WithFlippedBit(container, offset * 8));
        }
    }

    /// <summary>
    /// Asserts that the intact container decrypts and that every candidate of <see cref="Candidates"/> is
    /// rejected.
    /// </summary>
    /// <param name="container">An intact container.</param>
    /// <param name="decrypt">Decrypts a container with the right credential.</param>
    /// <returns>A task representing the assertion.</returns>
    internal static async Task AssertEveryCorruptionIsRejectedAsync(byte[] container, Func<byte[], Task> decrypt)
    {
        await decrypt(container);

        await AssertEveryCandidateIsRejectedAsync(Candidates(container), decrypt);
    }

    /// <summary>Asserts that each of the given candidates is rejected with a container exception.</summary>
    /// <param name="candidates">The damaged containers, with a description of each.</param>
    /// <param name="decrypt">Decrypts a container with the right credential.</param>
    /// <returns>A task representing the assertion.</returns>
    internal static async Task AssertEveryCandidateIsRejectedAsync(
        IEnumerable<(string Damage, byte[] Candidate)> candidates,
        Func<byte[], Task> decrypt)
    {
        ConcurrentBag<string> failures = [];
        int count = 0;

        // Materialised first: an empty sweep must fail rather than pass without checking anything.
        (string Damage, byte[] Candidate)[] all = [.. candidates];
        Assert.NotEmpty(all);

        await Parallel.ForEachAsync(
            all,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = Workers,
                CancellationToken = TestContext.Current.CancellationToken,
            },
            async (item, _) =>
            {
                Exception? exception = await Record.ExceptionAsync(() => decrypt(item.Candidate));
                Interlocked.Increment(ref count);

                if (exception is not (DataEncryptionFormatException or DataDecryptionException))
                {
                    failures.Add(
                        $"{item.Damage}: {(exception is null ? "decrypted without an error" : exception.GetType().FullName + ": " + exception.Message)}");
                }
            });

        Assert.Equal(all.Length, count);
        Assert.True(
            failures.IsEmpty,
            $"{failures.Count} of {all.Length} damaged containers were not rejected as they must be:\n"
            + string.Join('\n', failures.Order(StringComparer.Ordinal).Take(20)));
    }
}
