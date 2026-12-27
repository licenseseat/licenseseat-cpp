#pragma once

#include <licenseseat/json.hpp>
#include <licenseseat/licenseseat.hpp>

#include <cstdint>
#include <ctime>
#include <istream>
#include <string>

namespace licenseseat_example {

// A one-shot, local verifier. The application supplies the expected identity
// and public key independently of the untrusted certificate.
inline bool verify_machine_file(std::istream& input) noexcept {
    try {
        std::string bytes(licenseseat::json::MAX_JSON_BYTES + 1, '\0');
        input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        if (input.bad() || !input.eof())
            return false;
        bytes.resize(static_cast<std::size_t>(input.gcount()));
        const auto request = licenseseat::json::parse_strict(bytes);
        if (!request.is_object() || request.size() != 6)
            return false;

        for (const char* name : {"product_slug", "fingerprint", "license_key", "signing_public_key"}) {
            const auto& value = request.at(name).get_ref<const std::string&>();
            if (value.empty() || value.size() > 512 || licenseseat::json::has_unsafe_text(value))
                return false;
        }
        const auto& days = request.at("max_offline_days");
        if (!days.is_number_unsigned() || days == 0 || days > 36500)
            return false;

        licenseseat::Config config;
        config.product_slug = request.at("product_slug").get<std::string>();
        config.device_id = request.at("fingerprint").get<std::string>();
        config.telemetry_enabled = false;
        licenseseat::MachineFile file;
        file.certificate = request.at("certificate").get<std::string>();
        if (file.certificate.empty())
            return false;

        licenseseat::Client client(config);
        const auto verified = client.verify_machine_file(
            file, request.at("signing_public_key").get<std::string>(),
            request.at("license_key").get<std::string>(), config.device_id);
        if (!verified.is_ok() || !verified.value().valid || !verified.value().payload)
            return false;

        const auto& payload = *verified.value().payload;
        const auto now = static_cast<std::int64_t>(std::time(nullptr));
        return payload.license && payload.license->is_valid() && now >= payload.nbf &&
               now - payload.iat < days.get<std::int64_t>() * 86400;
    } catch (...) {
        // Never emit keys, certificate content or parser diagnostics.
        return false;
    }
}

}  // namespace licenseseat_example
