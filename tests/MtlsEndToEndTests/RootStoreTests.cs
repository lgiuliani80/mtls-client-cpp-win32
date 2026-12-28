using System.Security.Cryptography.X509Certificates;

namespace MtlsEndToEndTests;

[TestClass]
public sealed class RootStoreTests
{
    [TestMethod]
    [DataRow(null, StoreLocation.CurrentUser)]
    [DataRow("", StoreLocation.CurrentUser)]
    [DataRow("CurrentUser", StoreLocation.CurrentUser)]
    [DataRow("LocalMachine", StoreLocation.LocalMachine)]
    public void ParseRootStore_SelectsExpectedLocation(string? value, StoreLocation expected)
    {
        Assert.AreEqual(expected, TestCertificates.ParseRootStore(value));
    }

    [TestMethod]
    public void ParseRootStore_RejectsInvalidLocation()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() => TestCertificates.ParseRootStore("invalid"));
    }
}
