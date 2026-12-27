#pragma once

#include <licenseseat/licenseseat.hpp>

#include <cstdint>
#include <ctime>
#include <string>

namespace licenseseat::detail {

// One-shot policy shared by the standalone verifier and the C binding. Both
// callers bound input lengths and supply the expected identity independently.
inline bool verify_local_machine_file(const std::string& certificate, const std::string& product,
                                      const std::string& fingerprint, const std::string& license_key,
                                      const std::string& public_key, std::int64_t days) {
    if (certificate.empty() || days <= 0 || days > 36500)
        return false;

    Config config;
    config.product_slug = product;
    config.device_id = fingerprint;
    config.telemetry_enabled = false;
    MachineFile file;
    file.certificate = certificate;
    Client client(config);
    const auto verified = client.verify_machine_file(file, public_key, license_key, fingerprint);
    if (!verified.is_ok() || !verified.value().valid || !verified.value().payload)
        return false;

    const auto& payload = *verified.value().payload;
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    return payload.license && payload.license->is_valid() && now >= payload.nbf &&
           now - payload.iat < days * 86400;
}

} // namespace licenseseat::detail
