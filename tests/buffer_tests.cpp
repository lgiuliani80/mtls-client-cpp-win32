#include "mtls/mtls.h"

#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace {

void require(bool condition, const char* message) {
	if (!condition) throw std::runtime_error(message);
}

void check(SECURITY_STATUS status, const char* operation) {
	if (status != SEC_E_OK) {
		std::cerr << operation << ": 0x" << std::hex << static_cast<unsigned long>(status) << '\n';
		throw std::runtime_error(operation);
	}
}

class Server {
public:
	Server(const wchar_t* pin, bool tls12) {
		store_ = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
			CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"MY");
		require(store_ != nullptr, "Cannot open test certificate store");
		CRYPT_HASH_BLOB hash{};
		std::array<BYTE, 20> bytes{};
		DWORD size = static_cast<DWORD>(bytes.size());
		require(CryptStringToBinaryW(pin, 0, CRYPT_STRING_HEXRAW, bytes.data(), &size, nullptr, nullptr),
			"Cannot parse server certificate thumbprint");
		hash.cbData = size;
		hash.pbData = bytes.data();
		certificate_ = CertFindCertificateInStore(store_, X509_ASN_ENCODING, 0, CERT_FIND_HASH, &hash, nullptr);
		require(certificate_ != nullptr, "Cannot find server certificate");
		TLS_PARAMETERS tls{};
		tls.grbitDisabledProtocols = SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER |
			SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER | (tls12 ? SP_PROT_TLS1_3_SERVER : 0);
		SCH_CREDENTIALS config{};
		config.dwVersion = SCH_CREDENTIALS_VERSION;
		config.cCreds = 1;
		config.paCred = &certificate_;
		config.cTlsParameters = 1;
		config.pTlsParameters = &tls;
		TimeStamp expiry{};
		check(AcquireCredentialsHandleW(nullptr, const_cast<wchar_t*>(UNISP_NAME_W),
			SECPKG_CRED_INBOUND, nullptr, &config, nullptr, nullptr, &credentials_, &expiry),
			"AcquireCredentialsHandle(server)");
		haveCredentials_ = true;
	}

	~Server() {
		if (haveContext_) DeleteSecurityContext(&context_);
		if (haveCredentials_) FreeCredentialsHandle(&credentials_);
		if (certificate_) CertFreeCertificateContext(certificate_);
		if (store_) CertCloseStore(store_, 0);
	}

	mtls::Bytes Handshake(mtls::Bytes input) {
		std::array<SecBuffer, 2> buffers{{
			{static_cast<ULONG>(input.size()), SECBUFFER_TOKEN, input.data()}, {0, SECBUFFER_EMPTY, nullptr}}};
		SecBufferDesc in{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
		Output output;
		SecBufferDesc out{SECBUFFER_VERSION, 1, &output.buffer};
		ULONG attributes = 0;
		TimeStamp expiry{};
		const auto status = AcceptSecurityContext(&credentials_, haveContext_ ? &context_ : nullptr,
			&in, ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | ASC_REQ_MUTUAL_AUTH,
			SECURITY_NATIVE_DREP, &context_, &out, &attributes, &expiry);
		require(status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED, "Server handshake failed");
		haveContext_ = true;
		if (status == SEC_E_OK) {
			connected = true;
			check(QueryContextAttributesW(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes_), "Server stream sizes");
			PCCERT_CONTEXT remote = nullptr;
			check(QueryContextAttributesW(&context_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote),
				"Client did not authenticate with a certificate");
			CertFreeCertificateContext(remote);
		}
		return output.bytes();
	}

	mtls::Bytes Encrypt(std::span<const std::uint8_t> data) {
		mtls::Bytes output;
		while (!data.empty()) {
			const auto count = std::min<std::size_t>(data.size(), sizes_.cbMaximumMessage);
			mtls::Bytes record(sizes_.cbHeader + count + sizes_.cbTrailer);
			std::copy_n(data.begin(), count, record.begin() + sizes_.cbHeader);
			std::array<SecBuffer, 4> buffers{{
				{sizes_.cbHeader, SECBUFFER_STREAM_HEADER, record.data()},
				{static_cast<ULONG>(count), SECBUFFER_DATA, record.data() + sizes_.cbHeader},
				{sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, record.data() + sizes_.cbHeader + count},
				{0, SECBUFFER_EMPTY, nullptr}}};
			SecBufferDesc descriptor{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
			check(EncryptMessage(&context_, 0, &descriptor, 0), "Server EncryptMessage");
			for (const auto& buffer : buffers) {
				if (!buffer.cbBuffer) continue;
				const auto* first = static_cast<const std::uint8_t*>(buffer.pvBuffer);
				output.insert(output.end(), first, first + buffer.cbBuffer);
			}
			data = data.subspan(count);
		}
		return output;
	}

	mtls::Bytes Decrypt(mtls::Bytes input) {
		mtls::Bytes plaintext;
		while (!input.empty()) {
			std::array<SecBuffer, 4> buffers{{
				{static_cast<ULONG>(input.size()), SECBUFFER_DATA, input.data()},
				{0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}}};
			SecBufferDesc descriptor{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
			const auto status = DecryptMessage(&context_, &descriptor, 0, nullptr);
			require(status == SEC_E_OK || status == SEC_I_CONTEXT_EXPIRED, "Server DecryptMessage failed");
			std::size_t extra = 0;
			for (const auto& buffer : buffers) {
				if (status == SEC_E_OK && buffer.BufferType == SECBUFFER_DATA && buffer.cbBuffer) {
					const auto* first = static_cast<const std::uint8_t*>(buffer.pvBuffer);
					plaintext.insert(plaintext.end(), first, first + buffer.cbBuffer);
				}
				if (buffer.BufferType == SECBUFFER_EXTRA) extra = buffer.cbBuffer;
			}
			input.erase(input.begin(), input.end() - extra);
			closed = status == SEC_I_CONTEXT_EXPIRED;
		}
		return plaintext;
	}

	mtls::Bytes Shutdown() {
		DWORD value = SCHANNEL_SHUTDOWN;
		SecBuffer token{sizeof(value), SECBUFFER_TOKEN, &value};
		SecBufferDesc in{SECBUFFER_VERSION, 1, &token};
		check(ApplyControlToken(&context_, &in), "Server ApplyControlToken");
		Output output;
		SecBufferDesc out{SECBUFFER_VERSION, 1, &output.buffer};
		ULONG attributes = 0;
		TimeStamp expiry{};
		check(AcceptSecurityContext(&credentials_, &context_, nullptr,
			ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY,
			SECURITY_NATIVE_DREP, &context_, &out, &attributes, &expiry), "Server shutdown");
		return output.bytes();
	}

	bool connected = false;
	bool closed = false;

private:
	struct Output {
		SecBuffer buffer{0, SECBUFFER_TOKEN, nullptr};
		~Output() { if (buffer.pvBuffer) FreeContextBuffer(buffer.pvBuffer); }
		mtls::Bytes bytes() const {
			if (!buffer.cbBuffer) return {};
			const auto* first = static_cast<const std::uint8_t*>(buffer.pvBuffer);
			return {first, first + buffer.cbBuffer};
		}
	};
	HCERTSTORE store_ = nullptr;
	PCCERT_CONTEXT certificate_ = nullptr;
	CredHandle credentials_{};
	CtxtHandle context_{};
	bool haveCredentials_ = false;
	bool haveContext_ = false;
	SecPkgContext_StreamSizes sizes_{};
};

void test(const wchar_t* serverPin, const wchar_t* clientPin, bool tls12, bool corrupt) {
	Server server(serverPin, tls12);
	mtls::TlsClient original;
	original.SetClientCertificate(std::wstring_view(clientPin));
	original.SetServerCertificatePin(serverPin);
	mtls::TlsClient client(std::move(original));
	auto outbound = client.Start();
	for (int step = 0; step < 32; ++step) {
		auto response = server.Handshake(std::move(outbound));
		outbound.clear();
		for (const auto byte : response) {
			auto result = client.Process(std::span(&byte, 1));
			require(result.plaintext.empty(), "Handshake produced application data");
			outbound.insert(outbound.end(), result.ciphertext.begin(), result.ciphertext.end());
		}
		if (server.connected && client.IsConnected() && outbound.empty()) break;
	}
	require(server.connected && client.IsConnected(), "Buffer handshake did not finish");
	mtls::Bytes payload(128 * 1024 + 17);
	for (std::size_t index = 0; index < payload.size(); ++index)
		payload[index] = static_cast<std::uint8_t>(index);
	require(server.Decrypt(client.Encrypt(payload)) == payload, "Client multi-record encryption failed");
	auto encrypted = server.Encrypt(payload);
	if (corrupt) {
		encrypted.back() ^= 1;
		bool rejected = false;
		try { (void)client.Process(encrypted); }
		catch (const std::runtime_error&) { rejected = true; }
		require(rejected && !client.IsConnected(), "Corrupted TLS record was accepted");
		return;
	}
	mtls::Bytes decrypted;
	for (std::size_t offset = 0; offset < encrypted.size();) {
		const auto size = std::min<std::size_t>(offset == 0 ? 1 : 32771, encrypted.size() - offset);
		auto result = client.Process(std::span(encrypted).subspan(offset, size));
		decrypted.insert(decrypted.end(), result.plaintext.begin(), result.plaintext.end());
		require(!result.closed, "Session closed prematurely");
		offset += size;
	}
	require(decrypted == payload, "Fragmented/coalesced decryption failed");
	require(client.Encrypt({}).empty(), "Empty plaintext produced application data");
	require(client.Process({}).plaintext.empty(), "Empty ciphertext produced application data");
	if (tls12) {
		require(server.Decrypt(client.Shutdown()).empty() && server.closed, "Client close_notify failed");
		require(client.Process(server.Shutdown()).closed, "TLS shutdown reply was not accepted");
		return;
	}
	auto tail = server.Encrypt(std::array<std::uint8_t, 4>{'D', 'O', 'N', 'E'});
	const auto close = server.Shutdown();
	tail.insert(tail.end(), close.begin(), close.end());
	auto result = client.Process(tail);
	require(result.closed && result.plaintext == mtls::Bytes({'D', 'O', 'N', 'E'}),
		"Coalesced application data/close_notify was not handled correctly");
}

void testStop(const wchar_t* clientPin) {
	struct Pipes {
		std::array<HANDLE, 4> handles{};
		~Pipes() { for (const auto handle : handles) if (handle) CloseHandle(handle); }
	} pipes;
	auto& handles = pipes.handles;
	require(CreatePipe(&handles[0], &handles[1], nullptr, 4096), "CreatePipe(input)");
	require(CreatePipe(&handles[2], &handles[3], nullptr, 4096), "CreatePipe(output)");
	{
		mtls::HandleBridge bridge(handles[0], handles[3], 5000);
		bridge.Client().SetClientCertificate(std::wstring_view(clientPin));
		std::exception_ptr error;
		std::thread connection([&] {
			try { bridge.Connect(); }
			catch (...) { error = std::current_exception(); }
		});
		DWORD available = 0;
		const auto deadline = GetTickCount64() + 5000;
		while (GetTickCount64() < deadline) {
			if (!PeekNamedPipe(handles[2], nullptr, 0, nullptr, &available, nullptr) || available) break;
			Sleep(10);
		}
		bridge.Stop();
		connection.join();
		require(available != 0, "Connect did not emit ClientHello before Stop");
		require(error != nullptr, "Stop did not interrupt Connect");
		bool reported = false;
		try { bridge.RethrowError(); }
		catch (const std::runtime_error& exception) {
			reported = std::string(exception.what()).find("stopped") != std::string::npos;
		}
		require(reported, "Cancellation error was not retained");
	}
	DWORD flags = 0;
	for (const auto handle : handles)
		require(GetHandleInformation(handle, &flags), "Bridge closed an original HANDLE");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
	try {
		require(argc == 3, "Expected server and client certificate thumbprints");
		test(argv[1], argv[2], true, false);
		test(argv[1], argv[2], false, false);
		test(argv[1], argv[2], false, true);
		testStop(argv[2]);
		std::cout << "Buffer TLS tests passed\n";
		return 0;
	} catch (const std::exception& error) {
		std::cerr << error.what() << '\n';
		return 1;
	}
}
