#include <licenseseat/licenseseat.h>

#include "../../src/verify_machine_file.hpp"
#include "client.hpp"

#include <string>

namespace {

bool valid_text(const char* data, int32_t bytes, int32_t limit, bool lines = false) noexcept {
    if (!data || bytes <= 0 || bytes > limit)
        return false;
    bool has_text = false;
    for (int32_t i = 0; i < bytes; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (lines && (c == '\r' || c == '\n'))
            continue;
        if (c < 0x20 || c > 0x7e)
            return false;
        if (c != ' ')
            has_text = true;
    }
    return has_text;
}

std::string copy_text(const char* data, int32_t bytes) {
    return std::string(data, static_cast<std::size_t>(bytes));
}

int32_t status(licenseseat::ErrorCode code) noexcept {
    using licenseseat::ErrorCode;
    switch (code) {
        case ErrorCode::Success:
            return LICENSESEAT_OK;
        case ErrorCode::ConnectionTimeout:
        case ErrorCode::NetworkError:
        case ErrorCode::SSLError:
            return LICENSESEAT_NETWORK_ERROR;
        case ErrorCode::ServerError:
            return LICENSESEAT_SERVER_ERROR;
        case ErrorCode::AuthenticationFailed:
            return LICENSESEAT_AUTH_ERROR;
        case ErrorCode::SeatLimitExceeded:
            return LICENSESEAT_SEAT_LIMIT;
        case ErrorCode::DeviceAlreadyActivated:
            return LICENSESEAT_ALREADY_ACTIVATED;
        case ErrorCode::ParseError:
            return LICENSESEAT_INVALID_RESPONSE;
        case ErrorCode::InvalidParameter:
        case ErrorCode::MissingParameter:
            return LICENSESEAT_INVALID_INPUT;
        case ErrorCode::FileError:
        case ErrorCode::FileNotFound:
        case ErrorCode::Unknown:
            return LICENSESEAT_INTERNAL_ERROR;
        default:
            return LICENSESEAT_DENIED;
    }
}

enum class Operation { Activate, Validate, Deactivate, Entitlement };

int32_t perform(licenseseat_client* client, const char* text, int32_t bytes, Operation op) noexcept {
    if (!client)
        return LICENSESEAT_INVALID_INPUT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        // Never answer a feature query from a previous key or failed recheck.
        if (op != Operation::Entitlement)
            client->validated = false;
        if (!valid_text(text, bytes, 512))
            return LICENSESEAT_INVALID_INPUT;
        const auto key = copy_text(text, bytes);
        switch (op) {
            case Operation::Activate:
                return status(client->sdk.activate(key).error_code());
            case Operation::Validate: {
                const auto result = client->sdk.validate(key);
                if (result.is_error())
                    return status(result.error_code());
                client->validated = result.value().valid;
                return client->validated ? LICENSESEAT_OK : LICENSESEAT_DENIED;
            }
            case Operation::Deactivate:
                return status(client->sdk.deactivate(key, client->sdk.fingerprint()).error_code());
            case Operation::Entitlement:
                return client->validated && client->sdk.check_entitlement(key).active
                           ? LICENSESEAT_OK
                           : LICENSESEAT_DENIED;
        }
    } catch (...) {
        // Never expose exceptions, untrusted response text or credentials to a C caller.
    }
    return LICENSESEAT_INTERNAL_ERROR;
}

} // namespace

extern "C" {

int32_t LICENSESEAT_CALL licenseseat_init(licenseseat_client** out, const char* api_key,
                                         int32_t api_key_bytes, const char* product,
                                         int32_t product_bytes, const char* fingerprint,
                                         int32_t fingerprint_bytes) noexcept {
    if (!out || *out || !valid_text(api_key, api_key_bytes, 4096) ||
        !valid_text(product, product_bytes, 100) || !valid_text(fingerprint, fingerprint_bytes, 255))
        return LICENSESEAT_INVALID_INPUT;

    try {
        licenseseat::Config config;
        config.api_key = copy_text(api_key, api_key_bytes);
        if (config.api_key.find(' ') != std::string::npos)
            return LICENSESEAT_INVALID_INPUT;
        config.product_slug = copy_text(product, product_bytes);
        config.device_id = copy_text(fingerprint, fingerprint_bytes);
        config.telemetry_enabled = false;
        config.auto_validate_interval = 0;
        config.heartbeat_interval = 0;
        config.offline_license_refresh_interval = 0;
        config.network_recheck_interval = 0;
        *out = new licenseseat_client(std::move(config));
        return LICENSESEAT_OK;
    } catch (...) {
        return LICENSESEAT_INTERNAL_ERROR;
    }
}

int32_t LICENSESEAT_CALL licenseseat_activate(licenseseat_client* client, const char* key,
                                             int32_t key_bytes) noexcept {
    return perform(client, key, key_bytes, Operation::Activate);
}

int32_t LICENSESEAT_CALL licenseseat_validate(licenseseat_client* client, const char* key,
                                             int32_t key_bytes) noexcept {
    return perform(client, key, key_bytes, Operation::Validate);
}

int32_t LICENSESEAT_CALL licenseseat_deactivate(licenseseat_client* client, const char* key,
                                               int32_t key_bytes) noexcept {
    return perform(client, key, key_bytes, Operation::Deactivate);
}

int32_t LICENSESEAT_CALL licenseseat_check_entitlement(licenseseat_client* client,
                                                      const char* feature,
                                                      int32_t feature_bytes) noexcept {
    return perform(client, feature, feature_bytes, Operation::Entitlement);
}

int32_t LICENSESEAT_CALL licenseseat_verify_machine_file(
    const char* certificate, int32_t certificate_bytes, const char* product, int32_t product_bytes,
    const char* fingerprint, int32_t fingerprint_bytes, const char* key, int32_t key_bytes,
    const char* public_key, int32_t public_key_bytes, int32_t max_offline_days) noexcept {
    if (!valid_text(certificate, certificate_bytes, 256 * 1024, true) ||
        !valid_text(product, product_bytes, 100) || !valid_text(fingerprint, fingerprint_bytes, 255) ||
        !valid_text(key, key_bytes, 512) || !valid_text(public_key, public_key_bytes, 512) ||
        max_offline_days <= 0 || max_offline_days > 36500)
        return LICENSESEAT_INVALID_INPUT;

    try {
        const bool valid = licenseseat::detail::verify_local_machine_file(
            copy_text(certificate, certificate_bytes), copy_text(product, product_bytes),
            copy_text(fingerprint, fingerprint_bytes), copy_text(key, key_bytes),
            copy_text(public_key, public_key_bytes), max_offline_days);
        return valid ? LICENSESEAT_OK : LICENSESEAT_DENIED;
    } catch (...) {
        return LICENSESEAT_INTERNAL_ERROR;
    }
}

void LICENSESEAT_CALL licenseseat_free(licenseseat_client** slot) noexcept {
    if (slot) {
        delete *slot;
        *slot = nullptr;
    }
}

} // extern "C"
