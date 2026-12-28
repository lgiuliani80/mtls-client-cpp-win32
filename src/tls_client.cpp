#include "mtls/tls_client.h"

#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>
#include <ncrypt.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

[[noreturn]] void fail(const char* operation, unsigned long code) {
	std::ostringstream text;
	text << operation << ": 0x" << std::hex << std::setw(8) << std::setfill('0') << code;
	throw std::runtime_error(text.str());
}

struct StoreCloser {
	void operator()(void* value) const noexcept { if (value) CertCloseStore(value, 0); }
};
struct CertCloser {
	void operator()(const CERT_CONTEXT* value) const noexcept { if (value) CertFreeCertificateContext(value); }
};
using Store = std::unique_ptr<void, StoreCloser>;
using Certificate = std::unique_ptr<const CERT_CONTEXT, CertCloser>;

std::wstring normalizeThumbprint(std::wstring_view text) {
	std::wstring result;
	for (wchar_t character : text) {
		if (character == L' ' || character == L':' || character == L'-') continue;
		if (character >= L'a' && character <= L'f') character -= L'a' - L'A';
		if (!((character >= L'0' && character <= L'9') || (character >= L'A' && character <= L'F')))
			throw std::invalid_argument("Certificate thumbprint is not hexadecimal");
		result.push_back(character);
	}
	if (result.size() != 40 && result.size() != 64)
		throw std::invalid_argument("Certificate thumbprint must be SHA-1 or SHA-256");
	return result;
}

std::wstring thumbprint(PCCERT_CONTEXT certificate, std::size_t length) {
	std::array<BYTE, 32> hash{};
	DWORD size = static_cast<DWORD>(hash.size());
	if (!CertGetCertificateContextProperty(certificate,
		length == 40 ? CERT_SHA1_HASH_PROP_ID : CERT_SHA256_HASH_PROP_ID, hash.data(), &size))
		fail("CertGetCertificateContextProperty", GetLastError());
	constexpr wchar_t digits[] = L"0123456789ABCDEF";
	std::wstring text;
	for (DWORD index = 0; index < size; ++index) {
		text.push_back(digits[hash[index] >> 4]);
		text.push_back(digits[hash[index] & 15]);
	}
	return text;
}

bool hasPrivateKey(PCCERT_CONTEXT certificate) {
	for (DWORD property : {CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_CONTEXT_PROP_ID}) {
		DWORD size = 0;
		if (CertGetCertificateContextProperty(certificate, property, nullptr, &size)) return true;
		const DWORD error = GetLastError();
		if (error != CRYPT_E_NOT_FOUND) fail("Certificate private key lookup", error);
	}
	return false;
}

void checkPrivateKey(PCCERT_CONTEXT certificate) {
	HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
	DWORD specification = 0;
	BOOL mustFree = FALSE;
	if (!CryptAcquireCertificatePrivateKey(certificate,
		CRYPT_ACQUIRE_COMPARE_KEY_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
		nullptr, &key, &specification, &mustFree))
		fail("CryptAcquireCertificatePrivateKey", GetLastError());
	if (mustFree) {
		if (specification == CERT_NCRYPT_KEY_SPEC) NCryptFreeObject(key);
		else CryptReleaseContext(key, 0);
	}
}

Certificate findCertificate(HCERTSTORE store, const std::wstring* pin) {
	Certificate current;
	for (;;) {
		PCCERT_CONTEXT next = CertEnumCertificatesInStore(store, current.release());
		if (!next) {
			const DWORD error = GetLastError();
			if (error != CRYPT_E_NOT_FOUND) fail("CertEnumCertificatesInStore", error);
			return {};
		}
		current.reset(next);
		if (pin && thumbprint(next, pin->size()) != *pin) continue;
		if (!hasPrivateKey(next)) continue;
		checkPrivateKey(next);
		return current;
	}
}

mtls::Bytes readPfx(const std::filesystem::path& path) {
	std::ifstream file(path, std::ios::binary | std::ios::ate);
	if (!file) throw std::runtime_error("Cannot open PFX file");
	const auto length = file.tellg();
	if (length <= 0 || static_cast<unsigned long long>(length) > MAXDWORD)
		throw std::runtime_error("PFX file is empty or too large");
	mtls::Bytes bytes(static_cast<std::size_t>(length));
	file.seekg(0);
	if (!file.read(reinterpret_cast<char*>(bytes.data()), length))
		throw std::runtime_error("Cannot read PFX file");
	return bytes;
}

struct ContextBuffer {
	SecBuffer value{0, SECBUFFER_TOKEN, nullptr};
	~ContextBuffer() { if (value.pvBuffer) FreeContextBuffer(value.pvBuffer); }
	void appendTo(mtls::Bytes& bytes) const {
		if (value.cbBuffer) {
			const auto* first = static_cast<const std::uint8_t*>(value.pvBuffer);
			bytes.insert(bytes.end(), first, first + value.cbBuffer);
		}
	}
};

constexpr ULONG RequestFlags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
	ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY |
	ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS;

} // namespace

namespace mtls {

class TlsClient::Impl {
public:
	Impl() { SecInvalidateHandle(&context_); }

	~Impl() {
		if (contextValid_) DeleteSecurityContext(&context_);
		if (credentialsValid_) FreeCredentialsHandle(&credentials_);
	}

	void SetClientCertificate(std::wstring_view text) {
		ensureNew();
		const auto pin = normalizeThumbprint(text);
		for (DWORD location : {CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE}) {
			Store store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
				location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, L"MY"));
			if (!store) fail("CertOpenStore(My)", GetLastError());
			auto certificate = findCertificate(store.get(), &pin);
			if (certificate) {
				certificate_ = std::move(certificate);
				store_ = std::move(store);
				return;
			}
		}
		throw std::runtime_error("Client certificate not found with a private key in CurrentUser/My or LocalMachine/My");
	}

	void SetClientCertificate(const std::filesystem::path& path, const wchar_t* password) {
		ensureNew();
		auto bytes = readPfx(path);
		CRYPT_DATA_BLOB blob{static_cast<DWORD>(bytes.size()), bytes.data()};
		Store store(PFXImportCertStore(&blob, password, CRYPT_USER_KEYSET | PKCS12_NO_PERSIST_KEY));
		const DWORD error = store ? ERROR_SUCCESS : GetLastError();
		SecureZeroMemory(bytes.data(), bytes.size());
		if (!store) fail("PFXImportCertStore", error);
		auto certificate = findCertificate(store.get(), nullptr);
		if (!certificate) throw std::runtime_error("No client certificate with a private key was found in the PFX");
		certificate_ = std::move(certificate);
		store_ = std::move(store);
	}

	void SetServerCertificatePin(std::wstring_view text) {
		ensureNew();
		pin_ = normalizeThumbprint(text);
	}

	Bytes Start(std::wstring_view serverName) {
		ensureNew();
		if (serverName.find(L'\0') != std::wstring_view::npos)
			throw std::invalid_argument("Server name contains a null character");
		if (!certificate_) throw std::logic_error("A client certificate is required");
		serverName_ = serverName;
		state_ = State::Handshaking;
		try {
			TLS_PARAMETERS tls{};
			tls.grbitDisabledProtocols = SP_PROT_SSL2_CLIENT | SP_PROT_SSL3_CLIENT |
				SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT;
			SCH_CREDENTIALS config{};
			config.dwVersion = SCH_CREDENTIALS_VERSION;
			PCCERT_CONTEXT certificate = certificate_.get();
			config.cCreds = 1;
			config.paCred = &certificate;
			config.dwFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS |
				SCH_CRED_NO_SERVERNAME_CHECK;
			config.cTlsParameters = 1;
			config.pTlsParameters = &tls;
			TimeStamp expiry{};
			const auto status = AcquireCredentialsHandleW(nullptr,
				const_cast<wchar_t*>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND, nullptr, &config,
				nullptr, nullptr, &credentials_, &expiry);
			if (status != SEC_E_OK) fail("AcquireCredentialsHandle", status);
			credentialsValid_ = true;
			Bytes output;
			handshake(output, true);
			return output;
		} catch (...) {
			state_ = State::Failed;
			throw;
		}
	}

	TlsResult Process(std::span<const std::uint8_t> bytes) {
		if (state_ != State::Handshaking && state_ != State::Connected && state_ != State::Closing)
			throw std::logic_error("TLS session cannot process input in its current state");
		try {
			TlsResult result;
			// Bound retained ciphertext while still accepting arbitrarily large input spans.
			while (!bytes.empty()) {
				const auto count = std::min<std::size_t>(bytes.size(), 16 * 1024);
				input_.insert(input_.end(), bytes.begin(), bytes.begin() + count);
				bytes = bytes.subspan(count);
				processPending(result);
				if (input_.size() > 256 * 1024)
					throw std::runtime_error("TLS buffered input exceeds 256 KiB");
				if (state_ == State::Closed && !bytes.empty())
					throw std::runtime_error("Unexpected ciphertext after TLS close_notify");
			}
			result.handshakeComplete = state_ == State::Connected;
			result.closed = state_ == State::Closed;
			return result;
		} catch (...) {
			state_ = State::Failed;
			throw;
		}
	}

	Bytes Encrypt(std::span<const std::uint8_t> plaintext) {
		if (!IsConnected()) throw std::logic_error("TLS session is not connected");
		try {
			Bytes output;
			while (!plaintext.empty()) {
				const auto count = std::min<std::size_t>(plaintext.size(), sizes_.cbMaximumMessage);
				Bytes record(static_cast<std::size_t>(sizes_.cbHeader) + count + sizes_.cbTrailer);
				std::copy_n(plaintext.begin(), count, record.begin() + sizes_.cbHeader);
				std::array<SecBuffer, 4> buffers{{
					{sizes_.cbHeader, SECBUFFER_STREAM_HEADER, record.data()},
					{static_cast<ULONG>(count), SECBUFFER_DATA, record.data() + sizes_.cbHeader},
					{sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, record.data() + sizes_.cbHeader + count},
					{0, SECBUFFER_EMPTY, nullptr}}};
				SecBufferDesc descriptor{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
				const auto status = EncryptMessage(&context_, 0, &descriptor, 0);
				if (status != SEC_E_OK) fail("EncryptMessage", status);
				for (const auto& buffer : buffers) {
					if (!buffer.cbBuffer) continue;
					const auto* first = static_cast<const std::uint8_t*>(buffer.pvBuffer);
					output.insert(output.end(), first, first + buffer.cbBuffer);
				}
				plaintext = plaintext.subspan(count);
			}
			return output;
		} catch (...) {
			state_ = State::Failed;
			throw;
		}
	}

	Bytes Shutdown() {
		if (state_ == State::Closed || state_ == State::Closing) return {};
		if (!IsConnected()) throw std::logic_error("TLS session is not connected");
		try {
			DWORD shutdown = SCHANNEL_SHUTDOWN;
			SecBuffer token{sizeof(shutdown), SECBUFFER_TOKEN, &shutdown};
			SecBufferDesc input{SECBUFFER_VERSION, 1, &token};
			auto status = ApplyControlToken(&context_, &input);
			if (status != SEC_E_OK) fail("ApplyControlToken(SCHANNEL_SHUTDOWN)", status);
			ContextBuffer output;
			SecBufferDesc descriptor{SECBUFFER_VERSION, 1, &output.value};
			ULONG attributes = 0;
			TimeStamp expiry{};
			status = InitializeSecurityContextW(&credentials_, &context_, target(), RequestFlags,
				0, SECURITY_NATIVE_DREP, nullptr, 0, &context_, &descriptor, &attributes, &expiry);
			if (status != SEC_E_OK && status != SEC_I_CONTEXT_EXPIRED)
				fail("InitializeSecurityContext(shutdown)", status);
			Bytes bytes;
			output.appendTo(bytes);
			state_ = State::Closing;
			return bytes;
		} catch (...) {
			state_ = State::Failed;
			throw;
		}
	}

	bool IsConnected() const noexcept { return state_ == State::Connected; }

private:
	enum class State { New, Handshaking, Connected, Closing, Closed, Failed };

	void ensureNew() const {
		if (state_ != State::New) throw std::logic_error("TLS session has already been started");
	}

	wchar_t* target() noexcept { return serverName_.empty() ? nullptr : serverName_.data(); }

	void retainExtra(const SecBuffer* buffers, std::size_t count) {
		std::size_t extra = 0;
		for (std::size_t index = 0; index < count; ++index)
			if (buffers[index].BufferType == SECBUFFER_EXTRA) extra = buffers[index].cbBuffer;
		if (extra > input_.size()) throw std::runtime_error("Invalid Schannel extra buffer");
		input_.erase(input_.begin(), input_.end() - extra);
	}

	bool handshake(Bytes& ciphertext, bool first = false) {
		std::array<SecBuffer, 2> buffers{{
			{static_cast<ULONG>(input_.size()), SECBUFFER_TOKEN, input_.data()},
			{0, SECBUFFER_EMPTY, nullptr}}};
		SecBufferDesc input{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
		ContextBuffer output;
		SecBufferDesc descriptor{SECBUFFER_VERSION, 1, &output.value};
		ULONG attributes = 0;
		TimeStamp expiry{};
		const auto status = InitializeSecurityContextW(&credentials_, first ? nullptr : &context_,
			target(), RequestFlags, 0, SECURITY_NATIVE_DREP, first ? nullptr : &input,
			0, &context_, &descriptor, &attributes, &expiry);
		contextValid_ = SecIsValidHandle(&context_) != FALSE;
		if (status == SEC_E_INCOMPLETE_MESSAGE) return false;
		if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED)
			fail("InitializeSecurityContext", status);
		if (!first) retainExtra(buffers.data(), buffers.size());
		if (status == SEC_E_OK) {
			if (!(attributes & ISC_RET_CONFIDENTIALITY) || !(attributes & ISC_RET_STREAM))
				throw std::runtime_error("Schannel did not negotiate a confidential TLS stream");
			if (!pin_.empty()) {
				PCCERT_CONTEXT remote = nullptr;
				const auto query = QueryContextAttributesW(&context_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote);
				if (query != SEC_E_OK) fail("QueryContextAttributes(remote certificate)", query);
				Certificate certificate(remote);
				if (thumbprint(remote, pin_.size()) != pin_)
					throw std::runtime_error("Server certificate thumbprint does not match the configured pin");
			}
			const auto query = QueryContextAttributesW(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes_);
			if (query != SEC_E_OK) fail("QueryContextAttributes(stream sizes)", query);
			if (!sizes_.cbMaximumMessage) throw std::runtime_error("Invalid TLS maximum message size");
			state_ = State::Connected;
		}
		output.appendTo(ciphertext);
		return true;
	}

	void processPending(TlsResult& result) {
		while (!input_.empty()) {
			if (state_ == State::Closed) throw std::runtime_error("Unexpected ciphertext after TLS close_notify");
			if (state_ == State::Handshaking) {
				const auto before = input_.size();
				if (!handshake(result.ciphertext)) break;
				if (state_ == State::Handshaking && input_.size() == before) break;
				continue;
			}
			std::array<SecBuffer, 4> buffers{{
				{static_cast<ULONG>(input_.size()), SECBUFFER_DATA, input_.data()},
				{0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}}};
			SecBufferDesc descriptor{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
			const auto status = DecryptMessage(&context_, &descriptor, 0, nullptr);
			if (status == SEC_E_INCOMPLETE_MESSAGE) break;
			if (status != SEC_E_OK && status != SEC_I_RENEGOTIATE && status != SEC_I_CONTEXT_EXPIRED)
				fail("DecryptMessage", status);
			for (const auto& buffer : buffers) {
				if (status == SEC_E_OK && buffer.BufferType == SECBUFFER_DATA && buffer.cbBuffer) {
					const auto* first = static_cast<const std::uint8_t*>(buffer.pvBuffer);
					result.plaintext.insert(result.plaintext.end(), first, first + buffer.cbBuffer);
				}
			}
			const auto before = input_.size();
			retainExtra(buffers.data(), buffers.size());
			if (status == SEC_I_CONTEXT_EXPIRED) state_ = State::Closed;
			else if (status == SEC_I_RENEGOTIATE) {
				if (state_ == State::Closing) throw std::runtime_error("TLS renegotiation during shutdown");
				state_ = State::Handshaking;
				// Schannel may require an empty continuation for post-handshake messages.
				if (!handshake(result.ciphertext)) break;
			}
			if (input_.size() == before) throw std::runtime_error("Schannel made no progress");
		}
	}

	State state_ = State::New;
	Store store_;
	Certificate certificate_;
	std::wstring pin_;
	std::wstring serverName_;
	CredHandle credentials_{};
	CtxtHandle context_{};
	bool credentialsValid_ = false;
	bool contextValid_ = false;
	SecPkgContext_StreamSizes sizes_{};
	Bytes input_;
};

TlsClient::TlsClient() : impl_(new Impl) {}
TlsClient::~TlsClient() { delete impl_; }
TlsClient::TlsClient(TlsClient&& other) noexcept : impl_(std::exchange(other.impl_, nullptr)) {}
TlsClient& TlsClient::operator=(TlsClient&& other) noexcept {
	if (this != &other) {
		delete impl_;
		impl_ = std::exchange(other.impl_, nullptr);
	}
	return *this;
}
void TlsClient::SetClientCertificate(std::wstring_view pin) { impl_->SetClientCertificate(pin); }
void TlsClient::SetClientCertificate(const std::filesystem::path& path, const wchar_t* password) {
	impl_->SetClientCertificate(path, password);
}
void TlsClient::SetServerCertificatePin(std::wstring_view pin) { impl_->SetServerCertificatePin(pin); }
Bytes TlsClient::Start(std::wstring_view serverName) { return impl_->Start(serverName); }
TlsResult TlsClient::Process(std::span<const std::uint8_t> bytes) { return impl_->Process(bytes); }
Bytes TlsClient::Encrypt(std::span<const std::uint8_t> bytes) { return impl_->Encrypt(bytes); }
Bytes TlsClient::Shutdown() { return impl_->Shutdown(); }
bool TlsClient::IsConnected() const noexcept { return impl_ && impl_->IsConnected(); }

} // namespace mtls
