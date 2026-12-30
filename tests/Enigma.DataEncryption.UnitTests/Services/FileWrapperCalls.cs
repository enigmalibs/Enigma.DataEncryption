using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The calls the file-wrapper suites share: one encrypt and one decrypt for a given method, and every wrapper as
/// a list to iterate over.
/// </summary>
internal static class FileWrapperCalls
{
    /// <summary>Encrypts a file through the wrapper of the harness's method.</summary>
    internal static Task EncryptFileAsync(
        ContainerMethodHarness harness,
        string inputPath,
        string outputPath,
        Cipher cipher = Cipher.Aes256Gcm) =>
        harness.EncryptFileAsync(
            inputPath, outputPath, cipher, null, TestContext.Current.CancellationToken);

    /// <summary>Decrypts a file through the wrapper of the harness's method.</summary>
    internal static Task DecryptFileAsync(
        ContainerMethodHarness harness,
        string inputPath,
        string outputPath) =>
        harness.DecryptFileAsync(inputPath, outputPath, null, TestContext.Current.CancellationToken);

    /// <summary>All fourteen wrappers, invoked with a null receiver.</summary>
    /// <returns>One thunk per wrapper.</returns>
    internal static IEnumerable<Func<Task>> NullReceiverInvocations()
    {
        IPbkdf2DataEncryptionService? pbkdf2 = null;
        IArgon2DataEncryptionService? argon2 = null;
        IRsaDataEncryptionService? rsa = null;
        IMLKemDataEncryptionService? kem = null;
        IHybridDataEncryptionService? hybrid = null;

        byte[] password = PasswordTestData.PasswordBytes();
        char[] passwordChars = PasswordTestData.PasswordChars();
        string publicKeyPem = RsaTestData.GoldenPublicKeyPem();
        string privateKeyPem = RsaTestData.GoldenPrivateKeyPem();
        byte[] kemPublicKey = MLKemTestData.GoldenPublicKey("512");
        byte[] kemPrivateKey = MLKemTestData.GoldenPrivateKey("512");
        CancellationToken none = CancellationToken.None;

        yield return () => pbkdf2!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, cancellationToken: none);
        yield return () => pbkdf2!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, passwordChars, cancellationToken: none);
        yield return () => pbkdf2!.DecryptFileAsync("in", "out", password, cancellationToken: none);
        yield return () => pbkdf2!.DecryptFileAsync("in", "out", passwordChars, cancellationToken: none);
        yield return () => argon2!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, password, cancellationToken: none);
        yield return () => argon2!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, passwordChars, cancellationToken: none);
        yield return () => argon2!.DecryptFileAsync("in", "out", password, cancellationToken: none);
        yield return () => argon2!.DecryptFileAsync("in", "out", passwordChars, cancellationToken: none);
        yield return () => rsa!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, publicKeyPem, cancellationToken: none);
        yield return () => rsa!.DecryptFileAsync("in", "out", privateKeyPem, cancellationToken: none);
        yield return () => kem!.EncryptFileAsync("in", "out", Cipher.Aes256Gcm, kemPublicKey, cancellationToken: none);
        yield return () => kem!.DecryptFileAsync("in", "out", kemPrivateKey, cancellationToken: none);
        yield return () => hybrid!.EncryptFileAsync(
            "in", "out", Cipher.Aes256Gcm, publicKeyPem, kemPublicKey, cancellationToken: none);
        yield return () => hybrid!.DecryptFileAsync(
            "in", "out", privateKeyPem, kemPrivateKey, cancellationToken: none);
    }

    /// <summary>All fourteen wrappers, parameterised by the two paths.</summary>
    /// <returns>One thunk per wrapper.</returns>
    internal static IEnumerable<Func<string, string, Task>> PathInvocations()
    {
        IPbkdf2DataEncryptionService pbkdf2 = new Pbkdf2DataEncryptionService();
        IArgon2DataEncryptionService argon2 = new Argon2DataEncryptionService();
        IRsaDataEncryptionService rsa = new RsaDataEncryptionService();
        IMLKemDataEncryptionService kem = new MLKemDataEncryptionService();
        IHybridDataEncryptionService hybrid = new HybridDataEncryptionService();

        byte[] password = PasswordTestData.PasswordBytes();
        char[] passwordChars = PasswordTestData.PasswordChars();
        string publicKeyPem = RsaTestData.GoldenPublicKeyPem();
        string privateKeyPem = RsaTestData.GoldenPrivateKeyPem();
        byte[] kemPublicKey = MLKemTestData.GoldenPublicKey("512");
        byte[] kemPrivateKey = MLKemTestData.GoldenPrivateKey("512");
        CancellationToken none = CancellationToken.None;

        yield return (i, o) => pbkdf2.EncryptFileAsync(i, o, Cipher.Aes256Gcm, password, cancellationToken: none);
        yield return (i, o) => pbkdf2.EncryptFileAsync(i, o, Cipher.Aes256Gcm, passwordChars, cancellationToken: none);
        yield return (i, o) => pbkdf2.DecryptFileAsync(i, o, password, cancellationToken: none);
        yield return (i, o) => pbkdf2.DecryptFileAsync(i, o, passwordChars, cancellationToken: none);
        yield return (i, o) => argon2.EncryptFileAsync(i, o, Cipher.Aes256Gcm, password, cancellationToken: none);
        yield return (i, o) => argon2.EncryptFileAsync(i, o, Cipher.Aes256Gcm, passwordChars, cancellationToken: none);
        yield return (i, o) => argon2.DecryptFileAsync(i, o, password, cancellationToken: none);
        yield return (i, o) => argon2.DecryptFileAsync(i, o, passwordChars, cancellationToken: none);
        yield return (i, o) => rsa.EncryptFileAsync(i, o, Cipher.Aes256Gcm, publicKeyPem, cancellationToken: none);
        yield return (i, o) => rsa.DecryptFileAsync(i, o, privateKeyPem, cancellationToken: none);
        yield return (i, o) => kem.EncryptFileAsync(i, o, Cipher.Aes256Gcm, kemPublicKey, cancellationToken: none);
        yield return (i, o) => kem.DecryptFileAsync(i, o, kemPrivateKey, cancellationToken: none);
        yield return (i, o) => hybrid.EncryptFileAsync(
            i, o, Cipher.Aes256Gcm, publicKeyPem, kemPublicKey, cancellationToken: none);
        yield return (i, o) => hybrid.DecryptFileAsync(
            i, o, privateKeyPem, kemPrivateKey, cancellationToken: none);
    }
}
