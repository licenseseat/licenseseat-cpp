/**
 * Run one explicit operation on a dedicated test installation.
 * Unknown commands and missing required settings make no requests.
 */
#include <licenseseat/licenseseat.hpp>
#include <licenseseat/events.hpp>

#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>

namespace {
std::string setting(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

int show_access(const licenseseat::Client& client) {
    std::cout << "License is valid.\n";
    std::cout << (client.check_entitlement("pro").active ? "Pro enabled.\n" : "Pro unavailable.\n");
    return 0;
}

int run(const std::string& command) {
    if (command != "restore" && command != "activate" &&
        command != "validate" && command != "deactivate") {
        std::cerr << "Usage: basic_usage restore|activate|validate|deactivate\n";
        return 2;
    }

    licenseseat::Config config;
    config.api_key = setting("LICENSESEAT_EXAMPLE_API_KEY");
    config.product_slug = setting("LICENSESEAT_EXAMPLE_PRODUCT_SLUG");
    config.storage_path = setting("LICENSESEAT_EXAMPLE_STORAGE");
    config.software_version = setting("LICENSESEAT_EXAMPLE_VERSION");
    config.telemetry_enabled = false;
    if (config.api_key.rfind("pk_", 0) != 0 || config.api_key.size() <= 3 ||
        config.product_slug.empty() || !std::filesystem::path(config.storage_path).is_absolute()) {
        std::cerr << "Set the example publishable key, product slug and absolute private cache path.\n";
        return 2;
    }

    // Only the explicit key operations require a key. Restore reads the stored identity.
    const std::string key = command == "restore" ? "" : setting("LICENSESEAT_EXAMPLE_LICENSE_KEY");
    if (command != "restore" && key.find_first_not_of(" \t\r\n") == std::string::npos) {
        std::cerr << "Set LICENSESEAT_EXAMPLE_LICENSE_KEY for this operation.\n";
        return 2;
    }

    // Event payloads can contain credentials. Log only a fixed message.
    // Keep the handle if you need to call revoked.cancel() before shutdown.
    licenseseat::Client client(config);
    auto revoked = client.on(licenseseat::events::LICENSE_REVOKED, [](const std::any&) {
        std::cerr << "License revoked.\n";
    });

    if (command == "restore") {
        const auto restored = client.restore_license();
        if (restored.success) {
            return show_access(client);
        }
        std::cerr << "Restore status: " << licenseseat::client_status_to_string(restored.status) << '\n';
        return 1;
    }

    if (command == "deactivate") {
        const auto released = client.deactivate(key, client.device_id());
        if (released.is_error()) {
            std::cerr << "Device release was not confirmed.\n";
            return 1;
        }
        std::cout << (released.value().already_deactivated ? "Device already absent.\n"
                                                           : "Device released.\n");
        return 0;
    }

    if (command == "activate") {
        const auto activation = client.activate(key);
        if (activation.is_error()) {
            std::cerr << "Activation failed: "
                      << licenseseat::error_code_to_string(activation.error_code()) << '\n';
            return 1;
        }
        std::cout << "Device activated. Checking access.\n";
    }

    // A seat receipt alone never grants access. Even a successful HTTP request
    // can return a negative decision, for example on an unsupported version.
    const auto checked = client.validate(key, client.device_id());
    if (checked.is_error()) {
        std::cerr << "Validation failed: " << licenseseat::error_code_to_string(checked.error_code()) << '\n';
        return 1;
    }
    if (!checked.value().valid) {
        std::cerr << "License does not grant access.\n";
        return 1;
    }
    return show_access(client);
}
} // namespace

int main(int argc, char** argv) {
    try {
        return run(argc == 2 ? argv[1] : "");
    } catch (const std::exception&) {
        // Paths, keys and server messages do not belong in console output.
        std::cerr << "Could not complete the example operation.\n";
        return 1;
    }
}
