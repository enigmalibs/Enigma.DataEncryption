using System;

namespace Enigma.DataEncryption.Internal;

/// <summary>
/// The validation of the key-derivation costs a caller encrypts with, shared by the two password-based methods
/// and by their file-path wrappers.
/// </summary>
/// <remarks>
/// This is about arguments. The costs read from a container are bounded by <see cref="LimitsValidator"/>, which
/// reports them as a format error instead.
/// </remarks>
internal static class CostParameters
{
    // The parameter names below are the public ones, on purpose: they are what the exceptions report.

    /// <summary>Validates the PBKDF2 iteration count.</summary>
    /// <param name="iterations">The iteration count.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> is not greater than zero.</exception>
    internal static void ValidatePbkdf2(int iterations) =>
        RequirePositive(iterations, nameof(iterations), "The PBKDF2 iteration count");

    /// <summary>Validates the three Argon2 costs, in the order the public methods declare them.</summary>
    /// <param name="iterations">Passes over memory.</param>
    /// <param name="memorySizeKb">Memory cost in kibibytes.</param>
    /// <param name="degreeOfParallelism">Parallel lanes.</param>
    /// <exception cref="ArgumentOutOfRangeException">Any of the three is not greater than zero.</exception>
    internal static void ValidateArgon2(int iterations, int memorySizeKb, int degreeOfParallelism)
    {
        RequirePositive(iterations, nameof(iterations), "The Argon2 iteration count");
        RequirePositive(memorySizeKb, nameof(memorySizeKb), "The Argon2 memory size in KiB");
        RequirePositive(degreeOfParallelism, nameof(degreeOfParallelism), "The Argon2 degree of parallelism");
    }

    private static void RequirePositive(int value, string paramName, string description)
    {
        if (value <= 0)
        {
            throw new ArgumentOutOfRangeException(paramName, value, $"{description} must be greater than zero.");
        }
    }
}
