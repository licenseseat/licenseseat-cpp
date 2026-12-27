#pragma once

#include "licenseseat/events.hpp"
#include "licenseseat/licenseseat.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <utility>

// Both JUCE front ends must agree on device identity, cache policy and expiry.
namespace licenseseat_juce {
class Session {
  public:
    explicit Session(licenseseat::Config config) : client(std::move(config)) {}

    static std::shared_ptr<Session> create(licenseseat::Config config) {
        auto state = std::make_shared<Session>(std::move(config));
        const std::weak_ptr<Session> weak = state;
        // Automatic checks may revoke a license with no adapter callback.
        for (const auto* event : {licenseseat::events::VALIDATION_FAILED,
                                  licenseseat::events::VALIDATION_AUTH_FAILED,
                                  licenseseat::events::LICENSE_REVOKED}) {
            state->client.on(event, [weak](const std::any&) {
                if (auto self = weak.lock())
                    self->clear();
            });
        }
        // Only renew an existing grant here. Initial grants go through the
        // explicit activate, validate or restore completion below.
        for (const auto* event : {licenseseat::events::VALIDATION_SUCCESS,
                                  licenseseat::events::VALIDATION_OFFLINE_SUCCESS}) {
            state->client.on(event, [weak](const std::any& payload) {
                if (auto self = weak.lock()) {
                    if (const auto* result = std::any_cast<licenseseat::ValidationResult>(&payload)) {
                        const std::lock_guard<std::mutex> lock(self->mutex);
                        if (!self->cached.license.key().empty() &&
                            self->cached.license.key() == result->license.key())
                            self->setLocked(*result);
                    }
                }
            });
        }
        return state;
    }

    bool active() const noexcept {
        const auto limit = until.load(std::memory_order_acquire);
        if (limit == 0 || limit == unlimited)
            return limit != 0;
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count() < limit;
    }

    std::string key() const {
        const std::lock_guard<std::mutex> lock(mutex);
        return cached.license.key();
    }

    licenseseat::ValidationResult snapshot() const {
        const std::lock_guard<std::mutex> lock(mutex);
        return active() ? cached : licenseseat::ValidationResult{};
    }

    bool apply(const std::string& requestedKey,
               const licenseseat::Result<licenseseat::ValidationResult>& result) {
        const std::lock_guard<std::mutex> lock(mutex);
        if (result.is_ok() && result.value().valid &&
            result.value().license.key() == requestedKey && !requestedKey.empty()) {
            setLocked(result.value());
            return active();
        }
        if (result.is_error() && transient(result.error_code()) &&
            requestedKey == cached.license.key() && active())
            return false; // The check failed. The previous grant is unchanged.
        setLocked({});
        return false;
    }

    bool restore(const licenseseat::RestoreResult& restored) {
        const auto status = client.get_status();
        const std::lock_guard<std::mutex> lock(mutex);
        if (!restored.success || !restored.license || !status.valid ||
            status.license.key() != restored.license->key() || status.license.key().empty()) {
            setLocked({});
            return false;
        }
        setLocked(status);
        return active();
    }

    void clear() {
        const std::lock_guard<std::mutex> lock(mutex);
        setLocked({});
    }

    licenseseat::Client client;
    std::atomic<bool> shuttingDown{false};

  private:
    static bool transient(licenseseat::ErrorCode code) {
        using Error = licenseseat::ErrorCode;
        return code == Error::ConnectionTimeout || code == Error::NetworkError ||
               code == Error::ServerError;
    }

    void setLocked(const licenseseat::ValidationResult& result) {
        auto limit = result.valid ? unlimited : int64_t{0};
        if (result.offline)
            limit = std::min(limit, result.offline_valid_until.value_or(0));
        if (result.license.expires_at())
            limit = std::min<int64_t>(limit, std::chrono::duration_cast<std::chrono::seconds>(
                result.license.expires_at()->time_since_epoch()).count());
        cached = result;
        until.store(limit, std::memory_order_release);
    }

    static constexpr int64_t unlimited = (std::numeric_limits<int64_t>::max)();
    mutable std::mutex mutex;
    licenseseat::ValidationResult cached;
    std::atomic<int64_t> until{0};
};
} // namespace licenseseat_juce
