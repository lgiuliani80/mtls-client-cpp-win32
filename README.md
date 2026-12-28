# Win32 C++ mTLS transport

The solution contains:

- `mtls_transport.dll`: C++20 TLS client using native Schannel/SSPI and CryptoAPI.
- `mtls_client.exe`: framed echo client over a named pipe, serial port, or stdin/stdout.
- `MtlsNamedPipeServer`: C# 10 / .NET 10 named-pipe server using `SslStream`.
- `MtlsEndToEndTests` and `mtls_buffer_tests`: integration and buffer-engine tests.

TLS 1.2 and newer are enabled; TLS 1.3 availability depends on Windows configuration.
The native DLL links only the Windows `secur32`, `crypt32`, and `ncrypt`
libraries, in addition to the standard C++/Windows runtime.

## Build

Requirements: Windows 10 1809 or later, a recent Windows SDK, MSVC with C++20,
CMake 3.20 or later, and .NET 10 SDK or later. Native consumers must use a
compatible MSVC toolset, architecture, build configuration, and dynamic CRT:
the public C++ API passes standard-library objects across the DLL boundary.

Check your configured package sources before restoring:

```powershell
dotnet nuget list source
cmake -S . -B build
cmake --build build --config Debug
```

Visual Studio generators include the server and MSTest projects in the generated
solution and restore their packages during configuration. Other generators build
the managed projects through custom targets. The native projects have no NuGet
dependencies. The tests use MSTest from the configured NuGet sources.

## Buffer-only TLS API

`TlsClient` performs no transport I/O. It accepts and produces byte arrays:

```cpp
#include <mtls/tls_client.h>

mtls::TlsClient tls;
tls.SetClientCertificate(L"CLIENT_SHA1_OR_SHA256");
tls.SetServerCertificatePin(L"SERVER_SHA1_OR_SHA256"); // Optional.

auto clientHello = tls.Start(); // Send these bytes through your own transport.
// For each incoming ciphertext buffer:
// auto result = tls.Process(incoming);
// Send result.ciphertext, including during post-handshake processing.
// Consume result.plaintext; result.closed denotes authenticated TLS EOF.
// After tls.IsConnected(), send tls.Encrypt(applicationBytes).
```

`Start(serverName)` optionally supplies an SNI/Schannel target name, not a
network address. It returns the initial handshake token. Call it once per
instance, after setting a client certificate and any pin. `Process` accepts
partial records, fragmented handshakes, and several records in a single buffer;
it retains incomplete ciphertext internally. Empty input is permitted.
`handshakeComplete` means that the session is currently ready for `Encrypt`.
During a handshake continuation it can be false again. Always transmit returned
`ciphertext`, including TLS 1.3 post-handshake responses.

`Encrypt` splits plaintext at Schannel's negotiated maximum record size.
`Shutdown` returns the local TLS `close_notify`; send it through the transport
and continue processing incoming bytes until `closed`. Peer closure prevents
further encryption. A failed operation makes the TLS session unusable; create
a new client for a new connection. Errors are exceptions, not empty success
results. The retained incomplete-input limit is 256 KiB; complete input and
output buffers may be larger.

Calls on one `TlsClient` must be serialized. Buffers returned by the library
own their data and input spans need remain valid only for the duration of a call.

## HANDLE bridge

`HandleBridge` owns a buffer-based `TlsClient`, accessed through `Client()` for
certificate configuration, and adapts it to blocking application operations:

```cpp
#include <mtls/mtls.h>
#include <array>

void UseTransport(HANDLE transport)
{
    mtls::HandleBridge channel(transport, 20000, mtls::HandleIoMode::Overlapped);
    channel.Client().SetClientCertificate(L"CLIENT_SHA1_OR_SHA256");
    channel.Client().SetServerCertificatePin(L"SERVER_SHA1_OR_SHA256");
    channel.Connect();

    const std::array<std::uint8_t, 4> request{};
    channel.Send(request);
    std::array<std::uint8_t, 4> response{};
    // Receive can return fewer bytes than requested.
    const auto count = channel.Receive(response);
    (void)count;
    channel.Shutdown();
    channel.Stop();
}
```

```text
Application <-- plaintext --> HandleBridge / TlsClient (Schannel)
                                      |
                            ciphertext buffers
                                      |
                         ReadFile / WriteFile on HANDLE
                                      |
                                TLS peer
```

The bridge forwards TLS records over the supplied handles without adding
protocol framing. Its `Connect()` performs the TLS handshake.

Constructors accept either one duplex HANDLE or separate input/output HANDLEs.
The default mode is synchronous; use `Overlapped` only with handles opened with
`FILE_FLAG_OVERLAPPED`. Handles must describe a byte-stream transport.
The bridge duplicates them without taking ownership of the originals.
Do not perform competing I/O on the same transport while the bridge is active.

A dedicated reader drains ciphertext even while application writes are pending.
This is necessary for TLS 1.3 handshakes over unbuffered full-duplex pipes.
The incoming ciphertext queue is bounded at 4 MiB; overflowing it reports an
error rather than silently dropping data. The timeout is a whole-session budget
starting at `Connect`, not a per-read timeout. Synchronous I/O runs on owned
threads so cancellation does not affect unrelated caller-thread I/O.

Serialize `Connect`, `Send`, `Receive`, `Shutdown`, and certificate configuration.
`Stop` may run concurrently to cancel blocked operations; it is idempotent and
waits for the owned I/O threads to finish. Do not destroy/move an instance while
another thread is using it. After `Stop`, `RethrowError()` reports the first
recorded error. `Receive` returns zero for an empty destination or authenticated
TLS closure after buffered plaintext has been consumed. Raw transport EOF
without `close_notify` is reported as truncation.

## Certificates and trust

The client selects a certificate with an accessible private key by SHA-1 or
SHA-256 thumbprint from `CurrentUser\My`, then `LocalMachine\My`. Store/key
access errors are reported explicitly. A PFX can instead be loaded through
`SetClientCertificate(path, password)`: it is imported into an in-memory store
using `PKCS12_NO_PERSIST_KEY`, without installing certificates or persisting
private keys. A null password is allowed. Thumbprints accept spaces, colons,
and hyphens.

Schannel validates the server's chain, validity, and server-authentication usage
against the Windows trust stores. **Hostname matching is disabled**, even when
an SNI name is supplied.
Use this only where that identity policy is appropriate, preferably with a
separately verified server pin. A pin is an additional check, never a replacement
for chain validation. The example server requires a trusted client certificate
and optionally checks its pin; its revocation checking is disabled.

## Named-pipe example

In the first PowerShell terminal:

```powershell
dotnet run --project .\example\MtlsNamedPipeServer\MtlsNamedPipeServer.csproj `
    --configuration Debug -- `
    --pipe-name mtls-example `
    --server-cert-thumbprint SERVER_THUMBPRINT `
    --client-cert-thumbprint CLIENT_THUMBPRINT
```

In the second:

```powershell
.\build\Debug\mtls_client.exe `
    --transport '\\.\pipe\mtls-example' `
    --cert-thumbprint CLIENT_THUMBPRINT `
    --server-cert-thumbprint SERVER_THUMBPRINT `
    --message 'Hello over mTLS'
```

Use `--cert-pfx file.pfx [--cert-password password]` instead of
`--cert-thumbprint` to load a PFX. Both peer-pin options are optional.
The client opens a supplied transport path with `CreateFileW` and overlapped I/O.
Without a path, it uses separate synchronous stdin/stdout handles; diagnostics
go to stderr so stdout contains only TLS ciphertext.

The request/response format uses a four-byte big-endian length and up
to 1 MiB of payload, followed by authenticated `DONE`/`DONE` acknowledgments and
TLS closure. `--message-file` supplies binary input and `--timeout-ms` sets the
session budget (100 to 120000 ms, default 20000). The server explicitly sends
`close_notify` and then resumes accepting new connections.

## Tests

```powershell
cmake --build build --config Debug --target mtls_tests_build
dotnet test .\tests\MtlsEndToEndTests\MtlsEndToEndTests.csproj --configuration Debug
```

The tests cover named pipes and stdin/stdout, empty and binary messages up to
1 MiB, SHA-1/SHA-256 pins, incorrect pins, PFX/private-key loading and incorrect
passwords, stalled synchronous/overlapped I/O, and truncated input. A native
in-memory Schannel peer exercises the buffer API with byte-by-byte handshake
fragmentation, split/coalesced records, TLS 1.2 and OS-selected TLS, authenticated
closure, modified-record rejection, concurrent `Stop`, and HANDLE ownership.

One short-lived fixture is shared for the test class. It installs the test
client/server certificates in `CurrentUser\My` and a temporary CA in
`CurrentUser\Root`. **This temporarily changes trust for the current Windows
user and can require manual confirmation of a Windows security dialog.**
The test subjects are `MTLSTestCPPWin32_CA_YYYYMMDDHHmm`,
`MTLSTestCPPWin32_Server_YYYYMMDDHHmm`, and
`MTLSTestCPPWin32_Client_YYYYMMDDHHmm`. By default no machine-wide store is changed.
Setting `MTLS_TEST_ROOT_STORE=LocalMachine` instead installs the temporary root
in `LocalMachine\Root`; this requires administrator permissions and temporarily
trusts the test CA for all users. Use it only on an isolated test machine.

Cleanup removes and verifies the exact test certificates and deletes their
private keys. Until cleanup succeeds, the fixture retains a journal at
`%TEMP%\mtls-e2e-certificates-<id>.txt`. If the test host is forcibly terminated,
inspect the specific journal for that run, remove only its listed thumbprints
from the indicated stores, delete the listed My certificates'
private keys, and verify removal before deleting the journal. Never clean up
by subject alone.

The manually dispatched GitHub Actions workflow builds and tests on a hosted
`windows-latest` runner. It uses `LocalMachine\Root` for non-interactive test
trust and publishes the x64 Release executables, DLLs and test results as
workflow artifacts.

By default the harness selects the latest built Debug/Release binaries.
`MTLS_TEST_CLIENT`, `MTLS_TEST_SERVER` (the managed server DLL), and
`MTLS_TEST_BUFFERS` override their paths. The native tests can also run directly
while the fixture certificates are installed:

```powershell
.\build\Debug\mtls_buffer_tests.exe SERVER_SHA1 CLIENT_SHA1
```
