#pragma once

#include "mtls/tls_client.h"

namespace mtls {

enum class HandleIoMode { Synchronous, Overlapped };

class MTLS_API HandleBridge final {
public:
	explicit HandleBridge(HANDLE handle, DWORD timeoutMilliseconds = 20000);
	HandleBridge(HANDLE handle, DWORD timeoutMilliseconds, HandleIoMode mode);
	HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds = 20000);
	HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds, HandleIoMode mode);
	~HandleBridge();
	HandleBridge(HandleBridge&&) noexcept;
	HandleBridge& operator=(HandleBridge&&) noexcept;
	HandleBridge(const HandleBridge&) = delete;
	HandleBridge& operator=(const HandleBridge&) = delete;

	TlsClient& Client() noexcept;
	void Connect(std::wstring_view serverName = {});
	void Send(std::span<const std::uint8_t> data);
	std::size_t Receive(std::span<std::uint8_t> buffer);
	void Shutdown();
	void Stop() noexcept;
	void RethrowError() const;

private:
	class Impl;
	Impl* impl_;
};

} // namespace mtls
