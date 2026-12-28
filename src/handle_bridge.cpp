#include "mtls/handle_bridge.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace {

[[noreturn]] void fail(const char* operation, unsigned long code) {
	std::ostringstream text;
	text << operation << ": 0x" << std::hex << std::setw(8) << std::setfill('0') << code;
	throw std::runtime_error(text.str());
}

class Handle {
public:
	explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
	~Handle() { if (value_) CloseHandle(value_); }
	Handle(const Handle&) = delete;
	Handle& operator=(const Handle&) = delete;
	HANDLE get() const noexcept { return value_; }
private:
	HANDLE value_;
};

struct SignalOnExit {
	HANDLE event;
	~SignalOnExit() { SetEvent(event); }
};

HANDLE duplicateHandle(HANDLE value) {
	if (!value || value == INVALID_HANDLE_VALUE) throw std::invalid_argument("Invalid HANDLE");
	HANDLE duplicate = nullptr;
	if (!DuplicateHandle(GetCurrentProcess(), value, GetCurrentProcess(), &duplicate,
		0, FALSE, DUPLICATE_SAME_ACCESS))
		fail("DuplicateHandle", GetLastError());
	return duplicate;
}

HANDLE createEvent(bool manualReset) {
	HANDLE event = CreateEventW(nullptr, manualReset, FALSE, nullptr);
	if (!event) fail("CreateEvent", GetLastError());
	return event;
}

} // namespace

namespace mtls {

class HandleBridge::Impl {
public:
	Impl(HANDLE input, HANDLE output, DWORD timeout, HandleIoMode mode)
		: input_(duplicateHandle(input)), output_(duplicateHandle(output)),
		  stop_(createEvent(true)), request_(createEvent(false)), complete_(createEvent(true)),
		  start_(createEvent(true)), readerDone_(createEvent(true)), workerDone_(createEvent(true)),
		  timeout_(timeout), mode_(mode) {
		if (!timeout_) throw std::invalid_argument("Bridge timeout must be greater than zero");
		if (mode_ != HandleIoMode::Synchronous && mode_ != HandleIoMode::Overlapped)
			throw std::invalid_argument("Invalid handle I/O mode");
		try {
			if (mode_ == HandleIoMode::Synchronous)
				worker_ = std::thread([this] { work(); });
			reader_ = std::thread([this] { readTransport(); });
			watchdog_ = std::thread([this] {
				try {
					const HANDLE events[] = {stop_.get(), start_.get()};
					DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
					if (wait == WAIT_OBJECT_0 + 1)
						wait = WaitForSingleObject(stop_.get(), remaining());
					if (wait == WAIT_TIMEOUT) throw std::runtime_error("Handle bridge timed out");
					if (wait != WAIT_OBJECT_0)
						fail("WaitForMultipleObjects(watchdog)", wait == WAIT_FAILED ? GetLastError() : ERROR_INVALID_FUNCTION);
				} catch (...) {
					{
						std::lock_guard lock(errorMutex_);
						if (!error_) error_ = std::current_exception();
					}
					requestStop();
				}
				if (mode_ == HandleIoMode::Synchronous) {
					const HANDLE done[] = {readerDone_.get(), workerDone_.get()};
					// Repeat cancellation across the check-before-I/O race.
					while (WaitForMultipleObjects(2, done, TRUE, 10) == WAIT_TIMEOUT) {
						CancelSynchronousIo(reader_.native_handle());
						CancelSynchronousIo(worker_.native_handle());
					}
				}
			});
		} catch (...) {
			requestStop();
			if (reader_.joinable()) reader_.join();
			if (worker_.joinable()) worker_.join();
			throw;
		}
	}

	~Impl() {
		Stop();
		if (reader_.joinable()) reader_.join();
		if (worker_.joinable()) worker_.join();
		if (watchdog_.joinable()) watchdog_.join();
	}

	template<class Function>
	decltype(auto) Guard(Function&& function) {
		try {
			checkRunning();
			return function();
		} catch (...) {
			{
				std::lock_guard lock(errorMutex_);
				if (!error_) error_ = std::current_exception();
			}
			Stop();
			RethrowError();
			throw;
		}
	}

	TlsClient& Client() noexcept { return client_; }

	void Connect(std::wstring_view serverName) {
		if (started_) throw std::logic_error("Handle bridge has already been connected");
		started_ = true;
		deadline_ = GetTickCount64() + timeout_;
		SetEvent(start_.get());
		writeAll(client_.Start(serverName));
		while (!client_.IsConnected()) readTls();
	}

	void Send(std::span<const std::uint8_t> data) {
		ensureConnected();
		while (!data.empty()) {
			const auto count = std::min<std::size_t>(data.size(), 16 * 1024);
			writeAll(client_.Encrypt(data.first(count)));
			data = data.subspan(count);
		}
	}

	std::size_t Receive(std::span<std::uint8_t> buffer) {
		if (!started_) throw std::logic_error("Handle bridge is not connected");
		if (buffer.empty()) return 0;
		while (pendingOffset_ == pending_.size() && !closed_) {
			pending_.clear();
			pendingOffset_ = 0;
			readTls();
		}
		const auto count = std::min(buffer.size(), pending_.size() - pendingOffset_);
		std::copy_n(pending_.begin() + pendingOffset_, count, buffer.begin());
		pendingOffset_ += count;
		return count;
	}

	void Shutdown() {
		if (!started_) throw std::logic_error("Handle bridge is not connected");
		writeAll(client_.Shutdown());
	}

	void Stop() noexcept {
		requestStop();
		WaitForSingleObject(readerDone_.get(), INFINITE);
		if (mode_ == HandleIoMode::Synchronous) WaitForSingleObject(workerDone_.get(), INFINITE);
	}

	void RethrowError() const {
		std::lock_guard lock(errorMutex_);
		if (error_) std::rethrow_exception(error_);
	}

private:
	void requestStop() noexcept {
		SetEvent(stop_.get());
		readReady_.notify_all();
	}

	void checkRunning() const {
		if (WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0) {
			RethrowError();
			throw std::runtime_error("Handle bridge stopped");
		}
		if (started_) (void)remaining();
	}

	void ensureConnected() const {
		if (!started_ || !client_.IsConnected()) throw std::logic_error("Handle bridge is not connected");
	}

	DWORD remaining() const {
		const auto now = GetTickCount64();
		if (now >= deadline_) throw std::runtime_error("Handle bridge timed out");
		return static_cast<DWORD>(std::min<ULONGLONG>(deadline_ - now, MAXDWORD - 1));
	}

	void work() noexcept {
		SignalOnExit done{workerDone_.get()};
		const HANDLE events[] = {stop_.get(), request_.get()};
		for (;;) {
			const DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
			if (wait == WAIT_OBJECT_0) return;
			if (wait != WAIT_OBJECT_0 + 1) {
				{
					std::lock_guard lock(ioMutex_);
					io_.error = wait == WAIT_FAILED ? GetLastError() : ERROR_INVALID_FUNCTION;
				}
				SetEvent(complete_.get());
				return;
			}
			Io request;
			{
				std::lock_guard lock(ioMutex_);
				request = io_;
			}
			if (WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0) {
				request.error = ERROR_OPERATION_ABORTED;
			} else {
				const BOOL ok = request.write
					? WriteFile(request.handle, request.buffer, request.size, &request.transferred, nullptr)
					: ReadFile(request.handle, request.buffer, request.size, &request.transferred, nullptr);
				request.error = ok ? ERROR_SUCCESS : GetLastError();
			}
			{
				std::lock_guard lock(ioMutex_);
				io_ = request;
			}
			SetEvent(complete_.get());
		}
	}

	DWORD synchronousIo(HANDLE handle, void* buffer, DWORD size, DWORD& transferred, bool write) {
		const DWORD timeout = remaining();
		ResetEvent(complete_.get());
		{
			std::lock_guard lock(ioMutex_);
			io_ = {handle, buffer, size, 0, ERROR_SUCCESS, write};
		}
		SetEvent(request_.get());
		const HANDLE events[] = {complete_.get(), stop_.get()};
		const DWORD wait = WaitForMultipleObjects(2, events, FALSE, timeout);
		if (wait != WAIT_OBJECT_0) {
			const DWORD error = wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
			Stop();
			if (error) fail("WaitForMultipleObjects(handle I/O)", error);
			throw std::runtime_error(wait == WAIT_TIMEOUT ? "Handle bridge timed out" : "Handle bridge stopped");
		}
		std::lock_guard lock(ioMutex_);
		transferred = io_.transferred;
		return io_.error;
	}

	DWORD overlappedIo(HANDLE handle, void* buffer, DWORD size, DWORD& transferred, bool write) {
		const DWORD timeout = remaining();
		Handle event(createEvent(true));
		OVERLAPPED operation{};
		operation.hEvent = event.get();
		checkRunning();
		const BOOL ok = write ? WriteFile(handle, buffer, size, &transferred, &operation)
			: ReadFile(handle, buffer, size, &transferred, &operation);
		if (ok) return ERROR_SUCCESS;
		const DWORD error = GetLastError();
		if (error != ERROR_IO_PENDING) return error;
		const HANDLE events[] = {event.get(), stop_.get()};
		const DWORD wait = WaitForMultipleObjects(2, events, FALSE, timeout);
		if (wait == WAIT_OBJECT_0)
			return GetOverlappedResult(handle, &operation, &transferred, FALSE) ? ERROR_SUCCESS : GetLastError();
		const DWORD waitError = wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
		const BOOL cancelled = CancelIoEx(handle, &operation);
		const DWORD cancelError = cancelled ? ERROR_SUCCESS : GetLastError();
		// OVERLAPPED and buffer must outlive completion, even after cancellation.
		DWORD ignored = 0;
		GetOverlappedResult(handle, &operation, &ignored, TRUE);
		if (waitError) fail("WaitForMultipleObjects(handle I/O)", waitError);
		if (cancelError != ERROR_SUCCESS && cancelError != ERROR_NOT_FOUND)
			fail("CancelIoEx", cancelError);
		throw std::runtime_error(wait == WAIT_TIMEOUT ? "Handle bridge timed out" : "Handle bridge stopped");
	}

	DWORD handleIo(HANDLE handle, void* buffer, DWORD size, bool write) {
		checkRunning();
		DWORD transferred = 0;
		const DWORD error = mode_ == HandleIoMode::Synchronous
			? synchronousIo(handle, buffer, size, transferred, write)
			: overlappedIo(handle, buffer, size, transferred, write);
		if (!write && (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF)) return 0;
		if (error != ERROR_SUCCESS && !(error == ERROR_MORE_DATA && !write && transferred))
			fail(write ? "WriteFile(handle)" : "ReadFile(handle)", error);
		return transferred;
	}

	void writeAll(std::span<const std::uint8_t> bytes) {
		while (!bytes.empty()) {
			const auto size = static_cast<DWORD>(std::min<std::size_t>(bytes.size(), 16 * 1024));
			const auto written = handleIo(output_.get(), const_cast<std::uint8_t*>(bytes.data()), size, true);
			if (!written) throw std::runtime_error("Zero-byte handle write");
			bytes = bytes.subspan(written);
		}
	}

	void readTransport() noexcept {
		SignalOnExit done{readerDone_.get()};
		try {
			const HANDLE events[] = {stop_.get(), start_.get()};
			const DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
			if (wait == WAIT_OBJECT_0) return;
			if (wait != WAIT_OBJECT_0 + 1)
				fail("WaitForMultipleObjects(start)", wait == WAIT_FAILED ? GetLastError() : ERROR_INVALID_FUNCTION);
			while (WaitForSingleObject(stop_.get(), 0) != WAIT_OBJECT_0) {
				Bytes bytes(16 * 1024);
				DWORD count = 0;
				DWORD error = ERROR_SUCCESS;
				if (mode_ == HandleIoMode::Synchronous) {
					if (!ReadFile(input_.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr))
						error = GetLastError();
				} else {
					error = overlappedIo(input_.get(), bytes.data(), static_cast<DWORD>(bytes.size()), count, false);
				}
				if (WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0) break;
				if (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF || (!error && !count)) {
					{
						std::lock_guard lock(readMutex_);
						eof_ = true;
					}
					readReady_.notify_all();
					return;
				}
				if (error != ERROR_SUCCESS && !(error == ERROR_MORE_DATA && count))
					fail("ReadFile(handle)", error);
				bytes.resize(count);
				{
					std::lock_guard lock(readMutex_);
					if (queuedBytes_ + bytes.size() > 4 * 1024 * 1024)
						throw std::runtime_error("Handle bridge receive queue exceeds 4 MiB");
					queuedBytes_ += bytes.size();
					incoming_.push_back(std::move(bytes));
				}
				readReady_.notify_one();
			}
		} catch (...) {
			if (WaitForSingleObject(stop_.get(), 0) != WAIT_OBJECT_0) {
				std::lock_guard lock(errorMutex_);
				if (!error_) error_ = std::current_exception();
			}
			requestStop();
		}
	}

	void readTls() {
		Bytes bytes;
		{
			std::unique_lock lock(readMutex_);
			if (!readReady_.wait_for(lock, std::chrono::milliseconds(remaining()), [this] {
				return !incoming_.empty() || eof_ || WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0;
			}))
				throw std::runtime_error("Handle bridge timed out");
			checkRunning();
			if (incoming_.empty()) throw std::runtime_error("Unexpected transport EOF before TLS close_notify");
			bytes = std::move(incoming_.front());
			incoming_.pop_front();
			queuedBytes_ -= bytes.size();
		}
		auto result = client_.Process(bytes);
		writeAll(result.ciphertext);
		pending_.insert(pending_.end(), result.plaintext.begin(), result.plaintext.end());
		closed_ = result.closed;
	}

	struct Io {
		HANDLE handle = nullptr;
		void* buffer = nullptr;
		DWORD size = 0;
		DWORD transferred = 0;
		DWORD error = ERROR_SUCCESS;
		bool write = false;
	};

	Handle input_;
	Handle output_;
	Handle stop_;
	Handle request_;
	Handle complete_;
	Handle start_;
	Handle readerDone_;
	Handle workerDone_;
	DWORD timeout_;
	HandleIoMode mode_;
	TlsClient client_;
	bool started_ = false;
	bool closed_ = false;
	ULONGLONG deadline_ = 0;
	Bytes pending_;
	std::size_t pendingOffset_ = 0;
	std::mutex ioMutex_;
	Io io_;
	std::thread worker_;
	std::thread reader_;
	std::thread watchdog_;
	std::mutex readMutex_;
	std::condition_variable readReady_;
	std::deque<Bytes> incoming_;
	std::size_t queuedBytes_ = 0;
	bool eof_ = false;
	mutable std::mutex errorMutex_;
	std::exception_ptr error_;
};

HandleBridge::HandleBridge(HANDLE handle, DWORD timeout)
	: HandleBridge(handle, handle, timeout, HandleIoMode::Synchronous) {}
HandleBridge::HandleBridge(HANDLE handle, DWORD timeout, HandleIoMode mode)
	: HandleBridge(handle, handle, timeout, mode) {}
HandleBridge::HandleBridge(HANDLE input, HANDLE output, DWORD timeout)
	: HandleBridge(input, output, timeout, HandleIoMode::Synchronous) {}
HandleBridge::HandleBridge(HANDLE input, HANDLE output, DWORD timeout, HandleIoMode mode)
	: impl_(new Impl(input, output, timeout, mode)) {}
HandleBridge::~HandleBridge() { delete impl_; }
HandleBridge::HandleBridge(HandleBridge&& other) noexcept : impl_(std::exchange(other.impl_, nullptr)) {}
HandleBridge& HandleBridge::operator=(HandleBridge&& other) noexcept {
	if (this != &other) {
		delete impl_;
		impl_ = std::exchange(other.impl_, nullptr);
	}
	return *this;
}
TlsClient& HandleBridge::Client() noexcept { return impl_->Client(); }
void HandleBridge::Connect(std::wstring_view name) { impl_->Guard([&] { impl_->Connect(name); }); }
void HandleBridge::Send(std::span<const std::uint8_t> bytes) { impl_->Guard([&] { impl_->Send(bytes); }); }
std::size_t HandleBridge::Receive(std::span<std::uint8_t> bytes) {
	return impl_->Guard([&] { return impl_->Receive(bytes); });
}
void HandleBridge::Shutdown() { impl_->Guard([&] { impl_->Shutdown(); }); }
void HandleBridge::Stop() noexcept { if (impl_) impl_->Stop(); }
void HandleBridge::RethrowError() const { if (impl_) impl_->RethrowError(); }

} // namespace mtls
