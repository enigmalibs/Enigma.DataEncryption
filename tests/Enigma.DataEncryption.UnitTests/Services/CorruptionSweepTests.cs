using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Xunit;
using Xunit.Sdk;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// Tests the test helper: a sweep that cannot fail is what <see cref="CorruptionSweep"/> replaced, so it is
/// shown here to fail when it must.
/// </summary>
public sealed class CorruptionSweepTests
{
    private static readonly byte[] _intact = [0x10, 0x00, 0xFF, 0x20];

    [Fact]
    public async Task ItPassesWhenEveryCandidateIsRejected() =>
        await CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(_intact, Strict);

    /// <summary>The regression the old sweeps could not see: one damaged container decrypts.</summary>
    [Fact]
    public async Task ItFailsWhenACorruptedContainerDecrypts()
    {
        XunitException exception = await Assert.ThrowsAnyAsync<XunitException>(
            () => CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(
                _intact,
                candidate => candidate.Length == 4 && candidate[3] == 0xFF ? Task.CompletedTask : Strict(candidate)));

        Assert.Contains("1 of ", exception.Message);
        Assert.Contains("byte 3 set to 0xFF: decrypted without an error", exception.Message);
    }

    [Fact]
    public async Task ItFailsWhenAnotherExceptionEscapes()
    {
        XunitException exception = await Assert.ThrowsAnyAsync<XunitException>(
            () => CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(
                _intact,
                candidate => candidate.Length == 2
                    ? Task.FromException(new IndexOutOfRangeException())
                    : Strict(candidate)));

        Assert.Contains("truncated to 2 bytes: System.IndexOutOfRangeException", exception.Message);
    }

    /// <summary>A wrong credential would make every candidate fail, and the sweep prove nothing.</summary>
    [Fact]
    public async Task ItFailsWhenTheIntactContainerDoesNotDecrypt() =>
        await Assert.ThrowsAsync<DataDecryptionException>(
            () => CorruptionSweep.AssertEveryCorruptionIsRejectedAsync(
                _intact, _ => Task.FromException(new DataDecryptionException("wrong key"))));

    [Fact]
    public async Task ItFailsWhenThereIsNothingToCheck() =>
        await Assert.ThrowsAnyAsync<XunitException>(
            () => CorruptionSweep.AssertEveryCandidateIsRejectedAsync([], Strict));

    /// <summary>
    /// Every byte is overwritten twice, except where it already has the value, and every shorter length is
    /// there.
    /// </summary>
    [Fact]
    public void TheCandidatesAreCompleteAndAllDamaged()
    {
        List<(string Damage, byte[] Candidate)> candidates = [.. CorruptionSweep.Candidates(_intact)];

        // Four bytes twice, less the 0x00 and the 0xFF already in place, plus lengths 0 to 3.
        Assert.Equal((4 * 2) - 2 + 4, candidates.Count);
        Assert.DoesNotContain(candidates, c => c.Candidate.SequenceEqual(_intact));
        Assert.Equal(candidates.Count, candidates.Select(c => c.Damage).Distinct().Count());
    }

    /// <summary>One copy per header byte, each different from the original there and nowhere else.</summary>
    [Fact]
    public void TheHeaderEditsCoverEveryHeaderByteOnce()
    {
        byte[][] edits = [.. CorruptionSweep.HeaderEdits(_intact, 3).Select(edit => edit.Candidate)];

        Assert.Equal(3, edits.Length);
        for (int offset = 0; offset < edits.Length; offset++)
        {
            int[] changed = [.. Enumerable.Range(0, _intact.Length).Where(i => edits[offset][i] != _intact[i])];
            Assert.Equal([offset], changed);
        }
    }

    private static Task Strict(byte[] candidate) =>
        candidate.SequenceEqual(_intact)
            ? Task.CompletedTask
            : Task.FromException(new DataEncryptionFormatException("damaged"));
}
