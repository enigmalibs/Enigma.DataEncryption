using System.Security.Cryptography;
using Enigma.Core.Asymmetric.PublicKey;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>Generates the PEM-encoded RSA key pairs the suites use.</summary>
internal static class RsaKeyPems
{
    /// <summary>Generates a key pair with Enigma.Core, as an application would.</summary>
    /// <param name="keySizeBits">The modulus size; Enigma.Core refuses less than 2048 bits.</param>
    /// <param name="password">The passphrase to protect the private PEM with, or <see langword="null"/>.</param>
    /// <returns>The two PEMs.</returns>
    internal static (string PublicKeyPem, string PrivateKeyPem) Generate(
        int keySizeBits = 2048,
        char[]? password = null)
    {
        RsaKey key = new PublicKeyServiceFactory().CreatePublicKeyService().GenerateRsaKey(keySizeBits);
        return (key.ExportPublicKeyPem(), key.ExportPrivateKeyPem(password));
    }

    /// <summary>Generates a pair below 2048 bits with the platform's RSA, since Enigma.Core no longer does.</summary>
    /// <param name="keySizeBits">The modulus size.</param>
    /// <returns>The two PEMs. Enigma.Core still imports and uses them.</returns>
    internal static (string PublicKeyPem, string PrivateKeyPem) GenerateWeak(int keySizeBits)
    {
        using RSA rsa = RSA.Create(keySizeBits);
        return (rsa.ExportSubjectPublicKeyInfoPem(), rsa.ExportPkcs8PrivateKeyPem());
    }
}
