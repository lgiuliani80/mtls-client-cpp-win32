#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>
#include <vector>

#if defined(MTLS_TRANSPORT_EXPORTS)
#define MTLS_API __declspec(dllexport)
#else
#define MTLS_API __declspec(dllimport)
#endif

namespace mtls {

using Bytes = std::vector<std::uint8_t>;

struct TlsResult {
	Bytes ciphertext;
	Bytes plaintext;
	bool handshakeComplete = false;
	bool closed = false;
};

class MTLS_API TlsClient final {
public:
	TlsClient();
	~TlsClient();
	TlsClient(TlsClient&&) noexcept;
	TlsClient& operator=(TlsClient&&) noexcept;
	TlsClient(const TlsClient&) = delete;
	TlsClient& operator=(const TlsClient&) = delete;

	void SetClientCertificate(std::wstring_view thumbprint);
	void SetClientCertificate(const std::filesystem::path& pfxPath, const wchar_t* password);
	void SetServerCertificatePin(std::wstring_view thumbprint);

	Bytes Start(std::wstring_view serverName = {});
	TlsResult Process(std::span<const std::uint8_t> ciphertext);
	Bytes Encrypt(std::span<const std::uint8_t> plaintext);
	Bytes Shutdown();
	bool IsConnected() const noexcept;

private:
	class Impl;
	Impl* impl_;
};

} // namespace mtls
