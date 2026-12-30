using System.Threading.Tasks;
using Enigma.Core.Asymmetric.Pqc;
using Enigma.DataEncryption.UnitTests.Internal;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Services;

/// <summary>
/// The two variable-length fields of the hybrid header, each out of bounds in turn. Both are refused before a
/// buffer is allocated or a private key is used.
/// </summary>
/// <param name="keys">The shared key material.</param>
[Collection(HybridKeyCollection.Name)]
public sealed class HybridLengthFieldTests(HybridKeyFixture keys)
{
    private const MLKemParameterSet Default = MLKemParameterSet.MLKem1024;
    private const int DefaultN = HybridTestData.WrappedSecretLength2048;
    private const int DefaultM = MLKemTestData.EncapsulationLength1024;

    /// <summary>The three parameter sets.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<MLKemParameterSet> ParameterSets() => [.. HybridKeyFixture.AllParameterSets];

    /// <summary>
    /// Both length fields at one over their cap, at zero, negative, and at both extremes of
    /// <see cref="int"/> — rejected as format errors with <b>no key work attempted at all</b>: the service
    /// is wired with poisoned RSA <i>and</i> ML-KEM factories that throw if either is reached.
    /// </summary>
    /// <remarks>
    /// This is what the limits are for (<c>docs/format.md</c> §8). <see cref="int.MaxValue"/> is the pointed
    /// case — a claim of 2 GiB, which must cost a comparison to reject rather than an allocation to survive
    /// — and the hybrid has two fields that can carry it rather than one.
    /// </remarks>
    [Fact]
    public async Task EitherLengthFieldOutOfBoundsIsAFormatErrorWithNoKeyWork()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);
        HybridDataEncryptionService reader = HybridTestData.Service(
            publicKeyServiceFactory: new PoisonedPublicKeyServiceFactory(),
            mlKemServiceFactory: new PoisonedMLKemServiceFactory());

        int[] offsets =
        [
            HybridTestData.WrappedSecretLengthOffset,
            HybridTestData.EncapsulationLengthOffset(DefaultN),
        ];

        foreach (int offset in offsets)
        {
            foreach (int value in new[] { 4_097, 0, -1, int.MinValue, int.MaxValue })
            {
                byte[] edited = FormatTestData.WithInt32At(container, offset, value);

                await Assert.ThrowsAsync<DataEncryptionFormatException>(
                    () => HybridTestData.DecryptToBytesAsync(
                        keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), edited, service: reader));
            }
        }
    }

    /// <summary>Each zero-length field is named by the field name that rejected it, and they differ.</summary>
    [Fact]
    public async Task AZeroLengthFieldNamesTheRightField()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        DataEncryptionFormatException wrapped = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem,
                keys.MLKemPrivateKey(Default),
                FormatTestData.WithInt32At(container, HybridTestData.WrappedSecretLengthOffset, 0)));
        Assert.Contains("RSA wrapped-key length", wrapped.Message);

        DataEncryptionFormatException encapsulation = await Assert.ThrowsAsync<DataEncryptionFormatException>(
            () => HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem,
                keys.MLKemPrivateKey(Default),
                FormatTestData.WithInt32At(
                    container, HybridTestData.EncapsulationLengthOffset(DefaultN), 0)));
        Assert.Contains("ML-KEM encapsulation length", encapsulation.Message);
    }

    /// <summary>
    /// A length within its cap but longer than the stream can satisfy: the stream ends inside the header,
    /// which is a format error too. Both fields, since either can announce it.
    /// </summary>
    [Fact]
    public async Task ALengthBeyondTheEndOfTheStreamIsAFormatError()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);

        foreach (int offset in new[]
                 {
                     HybridTestData.WrappedSecretLengthOffset,
                     HybridTestData.EncapsulationLengthOffset(DefaultN),
                 })
        {
            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem,
                    keys.MLKemPrivateKey(Default),
                    FormatTestData.WithInt32At(container, offset, 4_096)));
        }
    }

    /// <summary>
    /// Tightening <i>either</i> cap refuses an otherwise valid container, and refuses it before either
    /// private key is used — the hybrid honours both caps independently (§8).
    /// </summary>
    [Fact]
    public async Task TighteningEitherCapRejectsAnOtherwiseValidHeader()
    {
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), HybridTestData.Plaintext(64),
            Cipher.Aes256Gcm, Default);
        HybridDataEncryptionService reader = HybridTestData.Service(
            publicKeyServiceFactory: new PoisonedPublicKeyServiceFactory(),
            mlKemServiceFactory: new PoisonedMLKemServiceFactory());

        foreach (DataEncryptionLimits limits in new[]
                 {
                     new DataEncryptionLimits { MaxWrappedKeyLength = DefaultN - 1 },
                     new DataEncryptionLimits { MaxEncapsulationLength = DefaultM - 1 },
                 })
        {
            await Assert.ThrowsAsync<DataEncryptionFormatException>(
                () => HybridTestData.DecryptToBytesAsync(
                    keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container, limits: limits,
                    service: reader));
        }
    }

    /// <summary>Limits exactly at both lengths are legal — the caps include their own value.</summary>
    [Fact]
    public async Task LimitsExactlyAtBothLengthsAreAccepted()
    {
        byte[] plaintext = HybridTestData.Plaintext(64);
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(Default), plaintext, Cipher.Aes256Gcm, Default);

        DataEncryptionLimits atCap = new()
        {
            MaxWrappedKeyLength = DefaultN,
            MaxEncapsulationLength = DefaultM,
        };

        Assert.Equal(
            plaintext,
            await HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(Default), container, limits: atCap));
    }

    /// <summary>And the default limits accept what the service itself writes, at every parameter set.</summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public async Task TheDefaultLimitsAcceptTheServicesOwnOutput(MLKemParameterSet parameterSet)
    {
        byte[] plaintext = HybridTestData.Plaintext(64);
        byte[] container = await HybridTestData.EncryptToBytesAsync(
            keys.RsaPublicKeyPem, keys.MLKemPublicKey(parameterSet), plaintext, Cipher.Aes256Gcm,
            parameterSet);

        Assert.Equal(
            plaintext,
            await HybridTestData.DecryptToBytesAsync(
                keys.RsaPrivateKeyPem, keys.MLKemPrivateKey(parameterSet), container,
                limits: DataEncryptionLimits.Default));
    }
}
