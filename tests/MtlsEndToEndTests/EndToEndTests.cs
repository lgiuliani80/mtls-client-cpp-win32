using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MtlsEndToEndTests;

[TestClass]
public sealed class EndToEndTests
{
    private const string WrongPin = "0000000000000000000000000000000000000000";
    private static TestCertificates certificates = null!;

    [ClassInitialize]
    public static void Initialize(TestContext _) => certificates = TestCertificates.Create();

    [ClassCleanup]
    public static void Cleanup() => certificates.Dispose();

    [TestMethod]
    public async Task NamedPipe_MutualTls_EchoAndDone()
    {
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            certificates.Server.Thumbprint, ["--message", "Hello over mTLS"]);
        AssertSuccess(result, 15);
    }

    [TestMethod]
    public async Task NamedPipe_EmptyPayload_EchoAndDone()
    {
        SessionResult result = await ProcessHarness.RunSession(certificates, null, null, ["--message", ""]);
        AssertSuccess(result, 0);
    }

    [TestMethod]
    [DataRow(128 * 1024 + 17)]
    [DataRow(1024 * 1024)]
    public async Task NamedPipe_LargeBinaryPayload_EchoAndDone(int size)
    {
        string path = Path.Combine(Path.GetTempPath(), $"mtls-test-{Guid.NewGuid():N}.bin");
        try
        {
            byte[] data = new byte[size];
            Random.Shared.NextBytes(data);
            await File.WriteAllBytesAsync(path, data);
            SessionResult result = await ProcessHarness.RunSession(certificates,
                certificates.Client.GetCertHashString(HashAlgorithmName.SHA256),
                certificates.Server.GetCertHashString(HashAlgorithmName.SHA256), ["--message-file", path]);
            AssertSuccess(result, data.Length);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [TestMethod]
    public async Task Stdio_MutualTls_EchoAndDone()
    {
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            certificates.Server.Thumbprint, ["--message", "stdio test"], stdio: true);
        AssertSuccess(result, 10);
    }

    [TestMethod]
    public async Task IncorrectServerPin_IsRejected()
    {
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            WrongPin, ["--message", "not sent"]);
        Assert.AreNotEqual(0, result.Client.ExitCode, result.Client.Stderr);
        Assert.IsTrue(result.Client.Stderr.Contains("Server certificate thumbprint does not match", StringComparison.Ordinal),
            $"Expected a server pin mismatch.\nClient: {result.Client.Stderr}\nServer: {result.ServerLog}");
    }

    [TestMethod]
    public async Task IncorrectClientPin_IsRejected()
    {
        SessionResult result = await ProcessHarness.RunSession(certificates, WrongPin,
            certificates.Server.Thumbprint, ["--message", "not accepted"],
            expectedServerLog: "client certificate pin mismatch");
        Assert.AreNotEqual(0, result.Client.ExitCode, result.Client.Stderr);
        Assert.IsTrue(result.ServerLog.Contains("client certificate pin mismatch", StringComparison.OrdinalIgnoreCase),
            $"Expected a client pin mismatch.\nClient: {result.Client.Stderr}\nServer: {result.ServerLog}");
    }

    [TestMethod]
    public async Task StalledPeer_ReportsBridgeTimeout()
    {
        ProcessResult result = await ProcessHarness.RunAgainstStalledPipe(certificates);
        Assert.AreNotEqual(0, result.ExitCode, result.Stderr);
        Assert.IsTrue(result.Stderr.Contains("Handle bridge timed out", StringComparison.Ordinal), result.Stderr);
    }

    [TestMethod]
    public async Task Buffers_FragmentedHandshakeAndRecords_ShutdownAndIntegrity()
    {
        ProcessResult result = await ProcessHarness.RunBufferTests(certificates);
        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.IsTrue(result.Stdout.Contains("Buffer TLS tests passed", StringComparison.Ordinal), result.Stdout);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Pfx_PrivateKey_AndPasswordValidation(bool wrongPassword)
    {
        string path = Path.Combine(Path.GetTempPath(), $"mtls-client-{Guid.NewGuid():N}.pfx");
        byte[] pfx = certificates.Client.Export(X509ContentType.Pkcs12, "test-password");
        try
        {
            await File.WriteAllBytesAsync(path, pfx);
            SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
                certificates.Server.Thumbprint, ["--message", "PFX"], clientPfx: path,
                pfxPassword: wrongPassword ? "incorrect" : "test-password");
            if (wrongPassword)
            {
                Assert.AreNotEqual(0, result.Client.ExitCode, result.Client.Stderr);
                Assert.IsTrue(result.Client.Stderr.Contains("PFXImportCertStore", StringComparison.Ordinal), result.Client.Stderr);
            }
            else AssertSuccess(result, 3);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
            File.Delete(path);
        }
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Stdio_TimeoutAndTruncation_AreReported(bool closeInput)
    {
        ProcessResult result = await ProcessHarness.RunAgainstStdio(certificates, closeInput);
        Assert.AreNotEqual(0, result.ExitCode, result.Stderr);
        Assert.IsTrue(result.Stderr.Contains(closeInput ? "Unexpected transport EOF" : "Handle bridge timed out",
            StringComparison.Ordinal), result.Stderr);
    }

    private static void AssertSuccess(SessionResult result, int bytes)
    {
        string diagnostics = $"Client: {result.Client.Stderr}\nServer: {result.ServerLog}";
        Assert.AreEqual(0, result.Client.ExitCode, diagnostics);
        Assert.IsTrue(result.Client.Stderr.Contains($"Echo verified: {bytes} bytes", StringComparison.Ordinal), diagnostics);
        Assert.IsTrue(result.Client.Stderr.Contains("Session complete", StringComparison.Ordinal), diagnostics);
        Assert.IsTrue(result.ServerLog.Contains("authenticated using", StringComparison.Ordinal), diagnostics);
    }
}
