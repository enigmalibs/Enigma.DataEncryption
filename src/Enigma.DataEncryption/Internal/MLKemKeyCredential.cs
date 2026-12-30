using System;

namespace Enigma.DataEncryption.Internal;

/// <summary>
/// The validation of a raw ML-KEM key, shared by methods <c>0x04</c> and <c>0x05</c> and by their file-path
/// wrappers.
/// </summary>
/// <remarks>
/// Only the presence of a key is checked here. Whether it is a well-formed key for the parameter set is known
/// to Enigma.Core alone, and <see cref="MLKemKeyTransport"/> reports that.
/// </remarks>
// ReSharper disable once InconsistentNaming
internal static class MLKemKeyCredential
{
    /// <summary>Validates that a key was supplied at all, before any stream is touched.</summary>
    /// <param name="key">The caller's raw FIPS 203 key bytes.</param>
    /// <param name="paramName">The name of the caller's parameter, for the exception.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="key"/> is empty.</exception>
    internal static void Validate(byte[] key, string paramName)
    {
        if (key is null)
        {
            throw new ArgumentNullException(paramName);
        }

        if (key.Length == 0)
        {
            throw new ArgumentException("The ML-KEM key must not be empty.", paramName);
        }
    }
}
