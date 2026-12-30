using System;
using System.Linq;
using System.Reflection;
using Xunit;

namespace Enigma.DataEncryption.UnitTests.Api;

/// <summary>
/// The validation of <see cref="DataEncryptionLimits"/> itself: a bound no container can satisfy is refused when
/// it is set. What the bounds do to a container is covered by <c>LimitsValidatorTests</c>.
/// </summary>
/// <remarks>
/// The properties are found by reflection, so a bound added later is tested without being listed here.
/// </remarks>
public sealed class DataEncryptionLimitsTests
{
    private static PropertyInfo[] Bounds() =>
        [.. typeof(DataEncryptionLimits)
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.PropertyType == typeof(int))];

    /// <summary>The name of every bound.</summary>
    /// <returns>The theory data.</returns>
    public static TheoryData<string> BoundNames() => [.. Bounds().Select(property => property.Name)];

    /// <summary>Guards the reflection: were it to find nothing, the theories below would check nothing.</summary>
    [Fact]
    public void ThereAreSixBounds() => Assert.Equal(6, Bounds().Length);

    [Theory]
    [MemberData(nameof(BoundNames))]
    public void ABoundThatIsNotPositiveIsRefused(string name)
    {
        PropertyInfo bound = typeof(DataEncryptionLimits).GetProperty(name)!;

        foreach (int value in new[] { 0, -1, int.MinValue })
        {
            TargetInvocationException wrapper = Assert.Throws<TargetInvocationException>(
                () => bound.SetValue(new DataEncryptionLimits(), value));

            ArgumentOutOfRangeException exception =
                Assert.IsType<ArgumentOutOfRangeException>(wrapper.InnerException);
            Assert.Equal(name, exception.ParamName);
            Assert.Equal(value, exception.ActualValue);
        }
    }

    [Theory]
    [MemberData(nameof(BoundNames))]
    public void APositiveBoundIsKept(string name)
    {
        PropertyInfo bound = typeof(DataEncryptionLimits).GetProperty(name)!;

        foreach (int value in new[] { 1, int.MaxValue })
        {
            DataEncryptionLimits limits = new();
            bound.SetValue(limits, value);

            Assert.Equal(value, bound.GetValue(limits));
        }
    }

    /// <summary>The same through the syntax callers write.</summary>
    [Fact]
    public void AnObjectInitializerIsChecked() =>
        Assert.Equal(
            nameof(DataEncryptionLimits.MaxArgon2MemorySizeKb),
            Assert.Throws<ArgumentOutOfRangeException>(
                () => new DataEncryptionLimits { MaxArgon2MemorySizeKb = 0 }).ParamName);
}
