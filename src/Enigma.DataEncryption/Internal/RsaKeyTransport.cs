using System;
using System.Security.Cryptography;
using Enigma.Core.Asymmetric.PublicKey;

namespace Enigma.DataEncryption.Internal;

/// <summary>
/// The RSAES-OAEP key transport methods <c>0x03</c> and <c>0x05</c> share: wrapping a 32-byte secret for the
/// recipient, recovering it, and translating each failure as <c>docs/format.md</c> §9 prescribes.
/// </summary>
/// <remarks>
/// Method <c>0x03</c> transports the data key itself, and the hybrid transports one of the two secrets its
/// data key is combined from. Nothing here depends on which of the two it is. The OAEP hash does differ:
/// method <c>0x03</c> passes the one its header records, and the hybrid always passes SHA-256.
/// </remarks>
internal static class RsaKeyTransport
{
    /// <summary>
    /// Wraps a secret under the recipient's public key, translating a key Enigma.Core cannot wrap with into
    /// an argument error.
    /// </summary>
    /// <param name="publicKeyService">Enigma.Core's RSA service.</param>
    /// <param name="secret">The 32-byte secret to transport.</param>
    /// <param name="publicKeyPem">The recipient's public key, PEM-encoded and already validated.</param>
    /// <param name="oaepHash">The OAEP padding hash, already validated.</param>
    /// <param name="paramName">The name of the caller's public-key parameter, for the exception.</param>
    /// <returns>The OAEP ciphertext, whose length becomes the header's <c>N</c>.</returns>
    /// <exception cref="ArgumentException"><paramref name="publicKeyPem"/> is not a readable RSA public-key PEM, or its modulus is too small for <paramref name="oaepHash"/>.</exception>
    /// <remarks>
    /// <para>
    /// <b>A modulus too small for the hash is the caller's public key being unusable, so it is reported
    /// that way.</b> RFC 8017 §7.1.1 needs <c>k &gt;= 2·hLen + 34</c> to wrap 32 bytes — 98 bytes for
    /// SHA-256, 130 for SHA-384, 162 for SHA-512 — and Enigma.Core reports a shortfall as
    /// <see cref="CryptographicException"/>. On the encrypt side the public key is the only thing the
    /// operation can be about, so the failure becomes an <see cref="ArgumentException"/> with the original
    /// kept as <see cref="Exception.InnerException"/>.
    /// </para>
    /// <para>
    /// The failure is translated rather than predicted from <see cref="RsaKey.KeySizeBits"/>: Enigma.Core
    /// already applies the RFC's rule, and a second copy of it here could only disagree.
    /// </para>
    /// </remarks>
    internal static byte[] Wrap(
        IPublicKeyService publicKeyService,
        byte[] secret,
        string publicKeyPem,
        RsaOaepHash oaepHash,
        string paramName)
    {
        RsaKey publicKey = RsaPemCredential.ImportPublicKey(publicKeyPem, paramName);

        try
        {
            return publicKeyService.EncryptOaep(secret, publicKey, oaepHash);
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException(
                $"The RSA public key cannot wrap a {DataEncryptionDefaults.DataKeySizeBytes}-byte key under OAEP-{oaepHash}. The modulus must be at least 2*hLen + 34 bytes (RFC 8017 §7.1.1): 98 for SHA-256, 130 for SHA-384, 162 for SHA-512.",
                paramName,
                exception);
        }
    }

    /// <summary>
    /// Recovers a secret from the header's OAEP ciphertext, translating an unwrap failure and rejecting
    /// anything that is not 32 bytes.
    /// </summary>
    /// <param name="publicKeyService">Enigma.Core's RSA service.</param>
    /// <param name="wrappedSecret">The OAEP ciphertext read from the header.</param>
    /// <param name="privateKeyPem">The recipient's private key, PEM-encoded and already validated.</param>
    /// <param name="keyPassword">The passphrase protecting <paramref name="privateKeyPem"/>, or <see langword="null"/>. Never cleared.</param>
    /// <param name="oaepHash">The OAEP padding hash: the header's for method <c>0x03</c>, SHA-256 for the hybrid.</param>
    /// <param name="method">The method the container was produced by, for the message.</param>
    /// <param name="paramName">The name of the caller's private-key parameter, for the exception.</param>
    /// <returns>The 32-byte secret, for the caller to clear.</returns>
    /// <exception cref="ArgumentException"><paramref name="privateKeyPem"/> is not a readable RSA private-key PEM.</exception>
    /// <exception cref="DataDecryptionException">The private key does not open the container.</exception>
    /// <exception cref="DataEncryptionFormatException">The ciphertext holds something other than 32 bytes.</exception>
    /// <remarks>
    /// <para>
    /// <b>Every OAEP failure becomes a decryption error, including an undecryptable private-key PEM.</b>
    /// Enigma.Core reports a wrong private key, a wrongly-passworded PEM, an encrypted PEM with no
    /// passphrase and a container whose OAEP-hash byte was edited as the <i>same</i>
    /// <see cref="CryptographicException"/>. The import and the unwrap are separate calls since
    /// Enigma.Core 2.0.0, so the passphrase could now be told apart, but <c>docs/format.md</c> §9 promises
    /// one exception for all four and callers rely on it. The original stays readable as
    /// <see cref="Exception.InnerException"/>.
    /// </para>
    /// <para>
    /// The length check guards the one thing OAEP does not: a hostile sender holding the recipient's public
    /// key can wrap any number of bytes, and a short secret would otherwise reach the block cipher or the
    /// key combiner. Key confirmation is no defence here, because whoever chose the secret can compute a
    /// matching tag.
    /// </para>
    /// </remarks>
    internal static byte[] Unwrap(
        IPublicKeyService publicKeyService,
        byte[] wrappedSecret,
        string privateKeyPem,
        char[]? keyPassword,
        RsaOaepHash oaepHash,
        EncryptionMethod method,
        string paramName)
    {
        byte[] secret;
        try
        {
            RsaKey privateKey = RsaPemCredential.ImportPrivateKey(privateKeyPem, keyPassword, paramName);

            secret = publicKeyService.DecryptOaep(wrappedSecret, privateKey, oaepHash);
        }
        catch (CryptographicException exception)
        {
            throw new DataDecryptionException(
                "The RSA private key does not open this container: the wrapped key could not be recovered. The key may not match the container, an encrypted private-key PEM may have been supplied with the wrong passphrase, or the container's header may have been edited.",
                exception);
        }

        if (secret.Length != DataEncryptionDefaults.DataKeySizeBytes)
        {
            int length = secret.Length;
            CryptoHelpers.Clear(secret);

            throw new DataEncryptionFormatException(
                $"The container's RSAES-OAEP ciphertext holds {length} bytes; a method 0x{(byte)method:X2} container must wrap a {DataEncryptionDefaults.DataKeySizeBytes}-byte key.");
        }

        return secret;
    }
}
