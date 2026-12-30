using System;
using Enigma.Core.Asymmetric.PublicKey;

namespace Enigma.DataEncryption.Internal;

/// <summary>
/// The RSA credential methods <c>0x03</c> and <c>0x05</c> share: the validation of a PEM-encoded key, and
/// its import into the handle Enigma.Core's RSA operations take.
/// </summary>
/// <remarks>
/// <para>
/// <b>A PEM that cannot be parsed is reported against the caller's own parameter.</b> Enigma.Core names its
/// parameter <c>pem</c>, which exists on none of this library's methods, so the
/// <see cref="ArgumentException"/> is raised again under the right name with the original kept as
/// <see cref="Exception.InnerException"/>. The type does not change: a bad PEM is a credential-supply error,
/// never a statement about the container (<c>docs/format.md</c> §9).
/// </para>
/// <para>
/// <b>A PEM that cannot be decrypted is not handled here.</b> A wrong or missing passphrase leaves
/// <see cref="ImportPrivateKey"/> as a <see cref="System.Security.Cryptography.CryptographicException"/>, and
/// <see cref="RsaKeyTransport"/> reports it together with an unwrap failure, as §9 requires.
/// </para>
/// </remarks>
internal static class RsaPemCredential
{
    /// <summary>Validates that a PEM was supplied at all, before any stream is touched.</summary>
    /// <param name="pem">The caller's PEM-encoded key.</param>
    /// <param name="paramName">The name of the caller's parameter, for the exception.</param>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="pem"/> is empty.</exception>
    internal static void Validate(string pem, string paramName)
    {
        if (pem is null)
        {
            throw new ArgumentNullException(paramName);
        }

        if (pem.Length == 0)
        {
            throw new ArgumentException("The PEM-encoded key must not be empty.", paramName);
        }
    }

    /// <summary>Imports a public key.</summary>
    /// <param name="pem">The PEM-encoded public key, already validated.</param>
    /// <param name="paramName">The name of the caller's parameter, for the exception.</param>
    /// <returns>A handle over the parsed key.</returns>
    /// <exception cref="ArgumentException"><paramref name="pem"/> is malformed, or holds no RSA public key.</exception>
    internal static RsaKey ImportPublicKey(string pem, string paramName)
    {
        try
        {
            return RsaKey.ImportPublicKeyPem(pem);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException("The PEM is not a readable RSA public key.", paramName, exception);
        }
    }

    /// <summary>Imports a private key.</summary>
    /// <param name="pem">The PEM-encoded private key, already validated.</param>
    /// <param name="password">The passphrase protecting <paramref name="pem"/>, or <see langword="null"/>. Never cleared.</param>
    /// <param name="paramName">The name of the caller's parameter, for the exception.</param>
    /// <returns>A handle over the parsed key.</returns>
    /// <exception cref="ArgumentException"><paramref name="pem"/> is malformed, or holds no RSA private key.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">
    /// <paramref name="pem"/> is encrypted and <paramref name="password"/> is missing or wrong.
    /// </exception>
    internal static RsaKey ImportPrivateKey(string pem, char[]? password, string paramName)
    {
        try
        {
            return RsaKey.ImportPrivateKeyPem(pem, password);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException("The PEM is not a readable RSA private key.", paramName, exception);
        }
    }
}
