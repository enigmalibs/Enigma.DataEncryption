using System;
using System.Security.Cryptography;
using Enigma.Core.Asymmetric.Pqc;

namespace Enigma.DataEncryption.Internal;

/// <summary>
/// The ML-KEM key establishment methods <c>0x04</c> and <c>0x05</c> share: encapsulating a secret for the
/// recipient, recovering it, and translating each failure as <c>docs/format.md</c> §9 prescribes.
/// </summary>
/// <remarks>
/// <b>The two directions are deliberately not symmetrical.</b> A failed encapsulation can only be about the
/// public key the caller supplied, so it is an argument error. A failed decapsulation can equally mean that
/// the container was edited, so it is a decryption error.
/// </remarks>
internal static class MLKemKeyTransport
{
    /// <summary>
    /// Encapsulates a fresh shared secret against the recipient's public key, translating a failure into the
    /// argument error it can only be.
    /// </summary>
    /// <param name="mlKemService">Enigma.Core's ML-KEM service for <paramref name="parameterSet"/>.</param>
    /// <param name="publicKey">The recipient's raw FIPS 203 encapsulation key, already validated as non-empty.</param>
    /// <param name="parameterSet">The parameter set to encapsulate under, for the message.</param>
    /// <param name="paramName">The name of the caller's public-key parameter, for the exception.</param>
    /// <returns>The encapsulation to write into the header, and the 32-byte shared secret for the caller to clear.</returns>
    /// <exception cref="ArgumentException"><paramref name="publicKey"/> is malformed or is not a key for <paramref name="parameterSet"/>.</exception>
    internal static (byte[] Encapsulation, byte[] SharedSecret) Encapsulate(
        IMLKemService mlKemService,
        byte[] publicKey,
        MLKemParameterSet parameterSet,
        string paramName)
    {
        try
        {
            return mlKemService.Encapsulate(publicKey);
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException(
                $"The ML-KEM public key could not be used to encapsulate a shared secret. It is malformed, or it is not a {parameterSet} key.",
                paramName,
                exception);
        }
    }

    /// <summary>
    /// Recovers the shared secret from the header's encapsulation, translating a decapsulation failure.
    /// </summary>
    /// <param name="mlKemService">Enigma.Core's ML-KEM service for <paramref name="parameterSet"/>.</param>
    /// <param name="encapsulation">The encapsulation read from the header.</param>
    /// <param name="privateKey">The recipient's raw FIPS 203 decapsulation key, already validated as non-empty.</param>
    /// <param name="parameterSet">The parameter set recorded at header offset 5, for the message.</param>
    /// <returns>The 32-byte shared secret, for the caller to clear.</returns>
    /// <exception cref="DataDecryptionException">The private key and the container's encapsulation cannot be combined.</exception>
    /// <remarks>
    /// <para>
    /// <b>Every decapsulation failure becomes a decryption error, including a private key of the wrong
    /// length.</b> Enigma.Core raises one <see cref="CryptographicException"/> whose own message names three
    /// causes at once — a malformed ciphertext, a malformed private key, or either being for a different
    /// parameter set — so they cannot be told apart without matching on message text. Two of those causes
    /// point in opposite directions: a wrong-length key is the caller's, while an edited parameter-set byte
    /// is the container's. Reporting an argument error for a tampered file would be worse than reporting a
    /// decryption error for a mis-supplied key, so both are wrapped, with the original kept as
    /// <see cref="Exception.InnerException"/> (<c>docs/format.md</c> §9).
    /// </para>
    /// <para>
    /// There is no length check on the result, unlike <see cref="RsaKeyTransport.Unwrap"/>: FIPS 203 fixes
    /// the shared-secret length at 32 bytes independently of the ciphertext, so no sender can influence it.
    /// </para>
    /// </remarks>
    internal static byte[] Decapsulate(
        IMLKemService mlKemService,
        byte[] encapsulation,
        byte[] privateKey,
        MLKemParameterSet parameterSet)
    {
        try
        {
            return mlKemService.Decapsulate(encapsulation, privateKey);
        }
        catch (CryptographicException exception)
        {
            throw new DataDecryptionException(
                $"The ML-KEM private key does not open this container: the shared secret could not be decapsulated. The key may be malformed, or it may not be a {parameterSet} key — which is what the container's parameter-set byte claims it was encapsulated under.",
                exception);
        }
    }
}
