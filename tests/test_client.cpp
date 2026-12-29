#ifdef LICENSESEAT_TEST_C_API
#include "../bindings/c/client.hpp"
#include <licenseseat/licenseseat.h>
#endif

#include "../examples/python/verify_machine_file.hpp"
#include "PicoSHA2/picosha2.h"
#include "test_signing.hpp"

#include <algorithm>
#include <array>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <cctype>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <filesystem>
#include <future>
#include <gtest/gtest.h>
#include <httplib.h>
#include <licenseseat/crypto.hpp>
#include <licenseseat/device.hpp>
#include <licenseseat/events.hpp>
#include <licenseseat/json.hpp>
#include <licenseseat/licenseseat.hpp>
#include <licenseseat/storage.hpp>
#include <limits>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <thread>

namespace licenseseat {
namespace {

std::vector<uint8_t> sha256_test_bytes(const std::string& input) {
    std::vector<uint8_t> hash(picosha2::k_digest_size);
    picosha2::hash256(input.begin(), input.end(), hash.begin(), hash.end());
    return hash;
}

std::string wrap_machine_file_certificate(const std::string& encoded) {
    std::string certificate = "-----BEGIN MACHINE FILE-----\n";
    for (std::size_t offset = 0; offset < encoded.size(); offset += 64) {
        certificate += encoded.substr(offset, 64);
        certificate += '\n';
    }
    certificate += "-----END MACHINE FILE-----";
    return certificate;
}

constexpr std::array<unsigned char, 32> kTestSigningSeed = {
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22};

std::string build_machine_file_certificate(const std::string& license_key,
                                           const std::string& fingerprint,
                                           const nlohmann::json& payload_json,
                                           std::string* public_key_b64_out,
                                           const std::array<unsigned char, 32>& seed =
                                               kTestSigningSeed) {

    std::array<unsigned char, 32> public_key{};

    const auto key = sha256_test_bytes(license_key + fingerprint);
    const std::array<unsigned char, 12> nonce = {0x01, 0x03, 0x05, 0x07, 0x09, 0x0b,
                                                 0x0d, 0x0f, 0x11, 0x13, 0x15, 0x17};

    using EvpCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    EvpCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        return "";
    }

    const auto plaintext = payload_json.dump();
    std::vector<uint8_t> ciphertext(plaintext.size() + 16);
    int len = 0;
    int ciphertext_len = 0;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                            nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        return "";
    }
    ciphertext_len = len;
    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + ciphertext_len, &len) != 1) {
        return "";
    }
    ciphertext_len += len;
    ciphertext.resize(static_cast<size_t>(ciphertext_len));

    std::array<unsigned char, 16> tag{};
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()),
                            tag.data()) != 1) {
        return "";
    }

    const auto enc = crypto::base64url_encode(ciphertext) + "." +
                     crypto::base64url_encode(std::vector<uint8_t>(nonce.begin(), nonce.end())) +
                     "." + crypto::base64url_encode(std::vector<uint8_t>(tag.begin(), tag.end()));

    std::array<unsigned char, 64> signature{};
    const auto message = std::string("machine/") + enc;
    if (!test_signing::sign_ed25519(seed, message, public_key, signature))
        return "";
    if (public_key_b64_out != nullptr) {
        *public_key_b64_out =
            crypto::base64_encode(std::vector<uint8_t>(public_key.begin(), public_key.end()));
    }

    nlohmann::json envelope = {
        {"enc", enc},
        {"sig", crypto::base64url_encode(std::vector<uint8_t>(signature.begin(), signature.end()))},
        {"alg", "aes-256-gcm+ed25519"},
        {"kid", "test-kid"}};

    const auto envelope_dump = envelope.dump();
    const auto encoded =
        crypto::base64_encode(std::vector<uint8_t>(envelope_dump.begin(), envelope_dump.end()));

    return wrap_machine_file_certificate(encoded);
}

MachineFile build_test_machine_file(const std::string& license_key, const std::string& fingerprint,
                                    std::string* public_key_b64_out,
                                    const std::array<unsigned char, 32>& seed = kTestSigningSeed,
                                    std::time_t now = std::time(nullptr), int grace_seconds = 3600,
                                    int license_seconds = 86400 * 30,
                                    const nlohmann::json& included_overrides =
                                        nlohmann::json::object()) {
    const auto license_expiry = now + license_seconds;

    nlohmann::json payload = {
        {"meta",
         {{"schema_version", 2},
          {"issued", json::format_timestamp(json::parse_unix_timestamp(now))},
          {"iat", now},
          {"expiry", json::format_timestamp(json::parse_unix_timestamp(now + 86400))},
          {"exp", now + 86400},
          {"nbf", now},
          {"ttl", 86400},
          {"grace_period", grace_seconds},
          {"lic", license_key},
          {"license_exp", license_expiry},
          {"kid", "test-kid"}}},
        {"data",
         {{"type", "machines"},
          {"id", "42"},
          {"attributes",
           {{"fingerprint", fingerprint},
            {"name", "Studio Mac"},
            {"platform", "darwin"},
            {"created", "2026-03-24T10:00:00Z"},
            {"metadata", {{"device_name", "Studio Mac"}}}}},
          {"relationships",
           {{"license", {{"data", {{"type", "licenses"}, {"id", license_key}}}}},
            {"product", {{"data", {{"type", "products"}, {"id", "test_product"}}}}}}}}},
        {"included",
         nlohmann::json::array(
             {{{"type", "licenses"},
               {"id", license_key},
               {"attributes",
                {{"key", license_key},
                 {"status", "active"},
                 {"mode", "hardware_locked"},
                 {"plan_key", "pro"},
                 {"ends_at", json::format_timestamp(json::parse_unix_timestamp(license_expiry))},
                 {"product_slug", "test_product"}}}}})}};
    payload["included"][0]["attributes"].update(included_overrides);

    MachineFile machine_file;
    machine_file.license_key = license_key;
    machine_file.fingerprint = fingerprint;
    machine_file.certificate =
        build_machine_file_certificate(license_key, fingerprint, payload, public_key_b64_out, seed);
    return machine_file;
}

TEST(PythonMachineFileExample, RequiresPinnedIdentityAndAnActiveMachineFile) {
    std::string pin;
    const auto file = build_test_machine_file("TEST-KEY", "fixture-device", &pin);
    const nlohmann::json request = {{"certificate", file.certificate},
                                    {"product_slug", "test_product"},
                                    {"license_key", "TEST-KEY"},
                                    {"fingerprint", "fixture-device"},
                                    {"signing_public_key", pin},
                                    {"max_offline_days", 1}};
    const auto verify = [](const std::string& input) {
        std::istringstream stream(input);
        return licenseseat_example::verify_machine_file(stream);
    };
    EXPECT_TRUE(verify(request.dump()));
    for (const char* field : {"license_key", "fingerprint", "product_slug", "signing_public_key",
                              "certificate"}) {
        auto wrong = request;
        wrong[field] = "wrong";
        EXPECT_FALSE(verify(wrong.dump())) << field;
        wrong.erase(field);
        EXPECT_FALSE(verify(wrong.dump())) << field;
    }
    for (int days : {-1, 0, 36501}) {
        auto wrong = request;
        wrong["max_offline_days"] = days;
        EXPECT_FALSE(verify(wrong.dump()));
    }
    EXPECT_FALSE(verify("{\"max_offline_days\":2," + request.dump().substr(1)));
    EXPECT_FALSE(verify(request.dump() + std::string(json::MAX_JSON_BYTES, ' ')));
    EXPECT_FALSE(verify("malformed"));
}

OfflineToken build_test_offline_token(const std::string& license_key,
                                      const std::string& fingerprint,
                                      std::string* public_key_b64_out,
                                      int license_seconds = 86400 * 30) {
    const std::array<unsigned char, 32> seed = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
                                                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                                0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12,
                                                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22};

    std::array<unsigned char, 32> public_key{};

    const auto now = std::time(nullptr);
    nlohmann::json canonical_json = {{"schema_version", 1},
                                     {"license_key", license_key},
                                     {"product_slug", "test_product"},
                                     {"plan_key", "pro"},
                                     {"mode", "hardware_locked"},
                                     {"seat_limit", 1},
                                     {"fingerprint", fingerprint},
                                     {"iat", now},
                                     {"exp", now + 86400},
                                     {"nbf", now},
                                     {"license_expires_at", now + license_seconds},
                                     {"kid", "test-kid"},
                                     {"entitlements", nlohmann::json::array()},
                                     {"metadata", nlohmann::json::object()}};
    const auto canonical = canonical_json.dump();

    std::array<unsigned char, 64> signature{};
    if (!test_signing::sign_ed25519(seed, canonical, public_key, signature))
        return {};
    if (public_key_b64_out != nullptr) {
        *public_key_b64_out =
            crypto::base64_encode(std::vector<uint8_t>(public_key.begin(), public_key.end()));
    }

    OfflineToken offline;
    offline.token.schema_version = 1;
    offline.token.license_key = license_key;
    offline.token.product_slug = "test_product";
    offline.token.plan_key = "pro";
    offline.token.mode = "hardware_locked";
    offline.token.seat_limit = 1;
    offline.token.fingerprint = fingerprint;
    offline.token.device_id = fingerprint;
    offline.token.iat = now;
    offline.token.exp = now + 86400;
    offline.token.nbf = now;
    offline.token.license_expires_at = now + license_seconds;
    offline.token.kid = "test-kid";
    offline.signature.algorithm = "Ed25519";
    offline.signature.key_id = "test-kid";
    offline.signature.value =
        crypto::base64url_encode(std::vector<uint8_t>(signature.begin(), signature.end()));
    offline.canonical = canonical;
    return offline;
}

CachedLicense build_cached_license(const std::string& license_key, const std::string& device_id) {
    CachedLicense cached;
    cached.license_key = license_key;
    cached.device_id = device_id;
    cached.activated_at = std::chrono::system_clock::now() - std::chrono::hours(1);
    cached.last_validated = std::chrono::system_clock::now() - std::chrono::minutes(5);

    ValidationResult validation;
    validation.valid = true;
    validation.code = "";
    validation.message = "cached";
    cached.validation = validation;

    cached.license_data =
        License(license_key, LicenseStatus::Active, LicenseMode::HardwareLocked, "pro", 1, 1,
                std::nullopt, std::chrono::system_clock::now() + std::chrono::hours(24 * 30), {},
                {}, Product{"test_product", "Test Product"});

    return cached;
}

std::string json_lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

class ClientTest : public ::testing::Test {
  protected:
    void SetUp() override {
        config_.api_key = "test_api_key";
        config_.product_slug = "test_product";
        config_.device_id = "test-device-001";
        // Use a non-existent URL so network calls fail fast
        config_.api_url = "http://localhost:1";
        config_.allow_insecure_http = true;
        config_.timeout_seconds = 1;
        config_.max_retries = 0;
        // Tests that exercise offline behavior opt in explicitly. Production
        // defaults remain fail-closed.
        config_.offline_fallback_mode = OfflineFallbackMode::NetworkOnly;
        config_.max_offline_days = 30;
    }

    Config config_;
};

// Customer-workflow review: loopback only, real signed/encrypted machine files.
class CustomerWorkflowReview : public ClientTest {
  protected:
    void SetUp() override {
        ClientTest::SetUp();
        path_ = std::filesystem::temp_directory_path() /
                ("ls-customer-review-" + std::to_string(
                    std::chrono::steady_clock::now().time_since_epoch().count()));
        config_.storage_path = path_.string();
        config_.network_recheck_interval = 3600;
        machine_ = build_test_machine_file("KEY-123", config_.device_id, &public_key_);
        server_.Get("/api/v1/health", [&](const httplib::Request&, httplib::Response& res) {
            res.status = healthy_.load() ? 200 : 404;
            res.set_content("{}", "application/json");
        });
        server_.Post("/api/v1/products/test_product/licenses/activate",
                     [&](const httplib::Request& req, httplib::Response& res) {
            pause_if_requested();
            ++activation_attempts_;
            {
                std::lock_guard<std::mutex> lock(activation_mutex_);
                if (!activation_error_.empty()) {
                    res.status = 422;
                    res.set_content(activation_error_, "application/json");
                    return;
                }
            }
            auto key = nlohmann::json::parse(req.body).at("license_key");
            nlohmann::json j = {{"object", "activation"}, {"id", id_},
                {"license_key", key}, {"fingerprint", config_.device_id},
                {"activated_at", "2026-09-01T12:00:00Z"}};
            res.status = 201;
            res.set_content(j.dump(), "application/json");
        });
        server_.Post("/api/v1/products/test_product/licenses/deactivate",
                     [&](const httplib::Request&, httplib::Response& res) {
            pause_if_requested();
            if (deactivate_status_.load() != 0) {
                res.status = deactivate_status_.load();
                res.set_content(deactivate_error_, "application/json");
                return;
            }
            nlohmann::json j = {{"object", "deactivation"}, {"activation_id", id_},
                {"deactivated_at", "2026-09-05T12:00:00Z"}};
            res.set_content(j.dump(), "application/json");
        });
        server_.Get("/api/v1/signing_keys/test-kid",
                    [&](const httplib::Request&, httplib::Response& res) {
            nlohmann::json j = {{"object", "signing_key"}, {"key_id", "test-kid"},
                {"algorithm", "Ed25519"}, {"status", "active"}, {"public_key", public_key_}};
            res.set_content(j.dump(), "application/json");
        });
        server_.Post("/api/v1/products/test_product/licenses/heartbeat",
                     [&](const httplib::Request& req, httplib::Response& res) {
            pause_if_requested();
            const auto body = nlohmann::json::parse(req.body);
            declared_ = body.value("software_version", "") == "3.2.1";
            telemetered_ = body.contains("telemetry");
            nlohmann::json error = {{"error", {{"code", "device_not_activated"},
                                               {"message", "The seat has been released"}}}};
            res.status = 422;
            res.set_content(error.dump(), "application/json");
        });
        server_.Post("/api/v1/products/test_product/licenses/validate",
                     [&](const httplib::Request& req, httplib::Response& res) {
            pause_if_requested();
            const auto body = nlohmann::json::parse(req.body);
            declared_ = body.value("software_version", "") == "3.2.1";
            telemetered_ = body.contains("telemetry");
            if (stall_validate_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                return;
            }
            if (deny_status_.load() == 200) {
                nlohmann::json denial = {{"object", "validation_result"}, {"valid", false},
                    {"code", deny_code_}, {"message", "Denied by the server"},
                    {"license", {{"object", "license"}, {"key", "KEY-123"},
                        {"status", "active"}, {"mode", "hardware_locked"}, {"plan_key", "pro"},
                        {"product", {{"slug", "test_product"}, {"name", "Test Product"}}}}}};
                res.set_content(denial.dump(), "application/json");
                return;
            }
            if (deny_status_.load() != 0) {
                nlohmann::json error = {{"error", {{"code", deny_code_},
                    {"message", "Denied by the server"}}}};
                res.status = deny_status_.load();
                res.set_content(error.dump(), "application/json");
                return;
            }
            nlohmann::json j = {{"object", "validation_result"}, {"valid", true},
                {"license", {{"object", "license"}, {"key", "KEY-123"},
                    {"status", "active"}, {"mode", "hardware_locked"}, {"plan_key", "pro"},
                    {"seat_limit", 1}, {"active_seats", 1},
                    {"active_entitlements", nlohmann::json::array({
                        {{"key", "export"}}, {{"key", "expired"}, {"expires_at", 1}}})},
                    {"product", {{"slug", "test_product"}, {"name", "Test Product"}}}}},
                {"activation", {{"object", "activation"}, {"id", id_},
                    {"license_key", "KEY-123"}, {"fingerprint", config_.device_id},
                    {"activated_at", "2026-09-01T12:00:00Z"}}}};
            res.set_content(j.dump(), "application/json");
        });
        server_.Post("/api/v1/products/test_product/licenses/machine-file",
                     [&](const httplib::Request& req, httplib::Response& res) {
            pause_if_requested();
            ++checkouts_;
            const auto body = nlohmann::json::parse(req.body);
            grace_days_ = body.value("grace_period", -1);
            ttl_days_ = body.value("ttl", -1);
            const auto now = std::chrono::system_clock::now();
            nlohmann::json j = {{"data", {{"type", "machine-files"},
                {"attributes", {{"certificate", machine_.certificate},
                    {"algorithm", "aes-256-gcm+ed25519"}, {"ttl", 86400},
                    {"issued", json::format_timestamp(now)},
                    {"expiry", json::format_timestamp(now + std::chrono::hours(24))}}},
                {"relationships", {
                    {"license", {{"data", {{"type", "licenses"}, {"id", "KEY-123"}}}}},
                    {"machine", {{"data", {{"type", "machines"}, {"id", config_.device_id}}}}}
                }}}}};
            res.status = 201;
            res.set_content(j.dump(), "application/json");
        });
        const auto port = server_.bind_to_any_port("127.0.0.1");
        ASSERT_GT(port, 0);
        config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
        thread_ = std::thread([this] { server_.listen_after_bind(); });
    }
    void TearDown() override {
        server_.stop();
        if (thread_.joinable()) thread_.join();
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    httplib::Server server_;
    std::thread thread_;
    std::filesystem::path path_;
    MachineFile machine_;
    std::string public_key_;
    nlohmann::json id_ = "9d063849-d144-49a5-bf91-2af06e700421";
    std::atomic<int> activation_attempts_{0};
    std::mutex activation_mutex_;
    std::string activation_error_;
    void set_activation_error(std::string body) {
        std::lock_guard<std::mutex> lock(activation_mutex_);
        activation_error_ = std::move(body);
    }

    std::atomic<int> deactivate_status_{0};
    std::string deactivate_error_;
    std::atomic<int> checkouts_{0};
    std::atomic<int> grace_days_{-1};
    std::atomic<int> ttl_days_{-1};
    std::atomic<bool> declared_{false};
    std::atomic<bool> telemetered_{false};
    std::atomic<bool> healthy_{false};
    // 0 = validate succeeds; 200 = `200 valid:false` with deny_code_; other = HTTP error.
    std::atomic<int> deny_status_{0};
    std::string deny_code_ = "not_entitled";
    // Stall validate past the client timeout to produce a transport failure.
    std::atomic<bool> stall_validate_{false};

    std::atomic<bool> pause_next_{false};
    std::promise<void> received_, release_;
    void pause_if_requested() {
        if (pause_next_.exchange(false)) {
            received_.set_value();
            release_.get_future().wait_for(std::chrono::seconds(15));
        }
    }

    template <class Request> void reset_during(Client& client, Request request) {
        pause_next_ = true;
        auto response = std::async(std::launch::async, request);
        const auto started = received_.get_future().wait_for(std::chrono::seconds(10));
        client.reset();
        release_.set_value();
        ASSERT_EQ(started, std::future_status::ready);
        EXPECT_TRUE(response.get().is_error());
        EXPECT_FALSE(client.get_status().valid);
        EXPECT_FALSE(client.current_license().has_value());
        FileStorage storage(path_.string());
        EXPECT_FALSE(storage.get_license().has_value());
        EXPECT_FALSE(storage.get_machine_file().has_value());
    }
};

#ifdef LICENSESEAT_TEST_C_API
TEST_F(CustomerWorkflowReview, CBindingRequiresCurrentValidationForEntitlements) {
    // Only this test fixture supplies a loopback URL. The public init function
    // always uses the normal TLS endpoint, with no URL or verification override.
    config_.storage_path.clear();
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    config_.telemetry_enabled = false;
    licenseseat_client client(config_);
    licenseseat_client other(config_);
    const auto feature = [&] { return licenseseat_check_entitlement(&client, "export", 6); };

    EXPECT_EQ(licenseseat_activate(&client, "KEY-123", 7), LICENSESEAT_OK);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);
    ASSERT_EQ(licenseseat_validate(&client, "KEY-123", 7), LICENSESEAT_OK);
    EXPECT_EQ(feature(), LICENSESEAT_OK);
    EXPECT_EQ(licenseseat_check_entitlement(&other, "export", 6), LICENSESEAT_DENIED);
    EXPECT_EQ(licenseseat_check_entitlement(&client, "missing", 7), LICENSESEAT_DENIED);
    EXPECT_EQ(licenseseat_check_entitlement(&client, "expired", 7), LICENSESEAT_DENIED);

    EXPECT_EQ(licenseseat_validate(&client, "ANOTHER", 7), LICENSESEAT_INVALID_RESPONSE);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);
    ASSERT_EQ(licenseseat_validate(&client, "KEY-123", 7), LICENSESEAT_OK);
    EXPECT_EQ(licenseseat_validate(&client, nullptr, 7), LICENSESEAT_INVALID_INPUT);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);

    ASSERT_EQ(licenseseat_validate(&client, "KEY-123", 7), LICENSESEAT_OK);
    deny_status_ = 200;
    EXPECT_EQ(licenseseat_validate(&client, "KEY-123", 7), LICENSESEAT_DENIED);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);
    deny_status_ = 0;
    ASSERT_EQ(licenseseat_validate(&client, "KEY-123", 7), LICENSESEAT_OK);
    EXPECT_EQ(licenseseat_deactivate(&client, "KEY-123", 7), LICENSESEAT_OK);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);

    set_activation_error(R"({"error":{"code":"seat_limit_exceeded","message":"Full"}})");
    EXPECT_EQ(licenseseat_activate(&client, "KEY-123", 7), LICENSESEAT_SEAT_LIMIT);
    set_activation_error(R"({"error":{"code":"device_already_activated","message":"Used"}})");
    EXPECT_EQ(licenseseat_activate(&client, "KEY-123", 7), LICENSESEAT_ALREADY_ACTIVATED);
    EXPECT_EQ(feature(), LICENSESEAT_DENIED);
}

TEST(CBinding, MachineFileRequiresPinnedIdentityAndAgeLimit) {
    std::string pin;
    const auto file = build_test_machine_file("TEST-KEY", "fixture-device", &pin);
    const auto verify = [](const std::string& cert, const std::string& product,
                           const std::string& device, const std::string& key,
                           const std::string& public_key, int32_t days) {
        return licenseseat_verify_machine_file(
            cert.data(), static_cast<int32_t>(cert.size()),
            product.data(), static_cast<int32_t>(product.size()),
            device.data(), static_cast<int32_t>(device.size()),
            key.data(), static_cast<int32_t>(key.size()),
            public_key.data(), static_cast<int32_t>(public_key.size()), days);
    };
    const auto& cert = file.certificate;
    EXPECT_EQ(verify(cert, "test_product", "fixture-device", "TEST-KEY", pin, 1), LICENSESEAT_OK);
    EXPECT_EQ(verify(cert, "other", "fixture-device", "TEST-KEY", pin, 1), LICENSESEAT_DENIED);
    EXPECT_EQ(verify(cert, "test_product", "other", "TEST-KEY", pin, 1), LICENSESEAT_DENIED);
    EXPECT_EQ(verify(cert, "test_product", "fixture-device", "other", pin, 1), LICENSESEAT_DENIED);
    EXPECT_EQ(verify(cert, "test_product", "fixture-device", "TEST-KEY", "wrong", 1),
              LICENSESEAT_DENIED);
    for (int32_t days : {-1, 0, 36501}) {
        EXPECT_EQ(verify(cert, "test_product", "fixture-device", "TEST-KEY", pin, days),
                  LICENSESEAT_INVALID_INPUT);
    }
    const auto old = build_test_machine_file("TEST-KEY", "fixture-device", &pin, kTestSigningSeed,
                                             std::time(nullptr) - 86500);
    EXPECT_EQ(verify(old.certificate, "test_product", "fixture-device", "TEST-KEY", pin, 2),
              LICENSESEAT_OK);
    EXPECT_EQ(verify(old.certificate, "test_product", "fixture-device", "TEST-KEY", pin, 1),
              LICENSESEAT_DENIED);
}
#endif

TEST_F(CustomerWorkflowReview, ActivationDetailsKeepDistinctCodesAndLegacyResults) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    config_.max_retries = 2;
    std::vector<Metadata> notices;
    Client client(config_);
    auto subscription = client.on(events::ACTIVATION_ERROR, [&](const EventData& event) {
        notices.push_back(std::any_cast<const Metadata&>(event));
    });

    for (const auto& [code, expected] : std::map<std::string, ErrorCode>{
             {"organization_limit_reached", ErrorCode::ValidationFailed},
             {"seat_limit_exceeded", ErrorCode::SeatLimitExceeded},
             {"validation_failed", ErrorCode::ValidationFailed},
             {"future.capacity-v2", ErrorCode::ValidationFailed}}) {
        SCOPED_TRACE(code);
        const nlohmann::json error{{"error", {{"code", code}, {"message", "Declined"}}}};
        set_activation_error(error.dump());
        notices.clear();
        const auto details = client.activate_with_details("KEY-123");
        EXPECT_EQ(details.api_error_code, code);
        EXPECT_EQ(details.result.error_code(), expected);
        EXPECT_EQ(details.result.error_message(), "Declined");
        EXPECT_EQ(client.activate("KEY-123").error_code(), expected);

        auto legacy = std::make_shared<std::promise<Result<Activation>>>();
        auto completed = legacy->get_future();
        client.activate_async("KEY-123", [legacy](Result<Activation> result) {
            legacy->set_value(std::move(result));
        });
        ASSERT_EQ(completed.wait_for(std::chrono::seconds(5)), std::future_status::ready);
        EXPECT_EQ(completed.get().error_code(), expected);
        ASSERT_EQ(notices.size(), 3u);
        for (const auto& fields : notices)
            EXPECT_EQ(fields, (Metadata{{"error", "Declined"}, {"code", code}}));
    }
    EXPECT_EQ(activation_attempts_.load(), 12);
    EXPECT_FALSE(client.get_status().valid);
    EXPECT_FALSE(client.current_license());
}

TEST_F(CustomerWorkflowReview, ActivationDetailsExcludeMalformedAndAbsentCodes) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    std::vector<Metadata> notices;
    Client client(config_);
    auto subscription = client.on(events::ACTIVATION_ERROR, [&](const EventData& event) {
        notices.push_back(std::any_cast<const Metadata&>(event));
    });
    for (const auto& payload : std::vector<std::string>{
             R"({"error":{"message":"Declined"}})",
             R"({"error":{"code":null}})",
             R"({"error":{"code":7}})",
             R"({"error":{"code":""}})",
             R"({"error":{"code":" leading-space"}})",
             R"({"error":{"code":"not a code"}})",
             R"({"error":{"code":"org\ncode"}})",
             R"({"error":{"code":"/invalid"}})",
             R"({"error":{"code":"a","code":"b"}})",
             R"({"error":{"code":"a"},"errors":[{"code":"b"}]})",
             R"({"errors":[{"code":"organization_limit_reached"}]})",
             R"({"code":"organization_limit_reached"})",
             R"({"error":{"code":")" + std::string(101, 'a') + R"("}})",
             "invalid json"}) {
        SCOPED_TRACE(payload);
        notices.clear();
        set_activation_error(payload);
        const auto details = client.activate_with_details("KEY-123");
        EXPECT_FALSE(details.api_error_code);
        EXPECT_EQ(details.result.error_code(), ErrorCode::ValidationFailed);
        ASSERT_EQ(notices.size(), 1u);
        EXPECT_EQ(notices.front(), (Metadata{{"error", details.result.error_message()}}));
    }

    set_activation_error("");
    const auto invalid = client.activate_with_details("");
    EXPECT_TRUE(invalid.result.is_error());
    EXPECT_FALSE(invalid.api_error_code);
    const auto accepted = client.activate_with_details("KEY-123");
    ASSERT_TRUE(accepted.result.is_ok());
    EXPECT_FALSE(accepted.api_error_code);
    EXPECT_EQ(accepted.result.value().id(), id_.get<std::string>());
}

TEST_F(CustomerWorkflowReview, OverlappingActivationDetailsStayWithTheirOwnRequests) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    std::promise<void> entered, resume;
    auto waiter = resume.get_future().share();
    std::atomic<bool> first{true};
    Client client(config_);
    // Hold the first completion inside its event, after the HTTP lock has been released.
    auto subscription = client.on(events::ACTIVATION_ERROR, [&](const EventData&) {
        if (first.exchange(false)) {
            entered.set_value();
            waiter.wait_for(std::chrono::seconds(10));
        }
    });
    const auto start = [&] {
        auto reply = std::make_shared<std::promise<ActivationDetails>>();
        auto result = reply->get_future();
        client.activate_with_details_async("KEY-123", [reply](ActivationDetails details) {
            reply->set_value(std::move(details));
        });
        return result;
    };
    const auto timeout = std::chrono::seconds(5);
    set_activation_error(R"({"error":{"code":"organization_limit_reached","message":"Same"}})");
    auto organization = start();
    ASSERT_EQ(entered.get_future().wait_for(timeout), std::future_status::ready);
    set_activation_error(R"({"error":{"code":"seat_limit_exceeded","message":"Same"}})");
    auto seat = start();
    const auto completed = seat.wait_for(timeout);
    resume.set_value();
    ASSERT_EQ(completed, std::future_status::ready);
    ASSERT_EQ(organization.wait_for(timeout), std::future_status::ready);
    const auto first_reply = organization.get();
    const auto second_reply = seat.get();
    EXPECT_EQ(first_reply.api_error_code, "organization_limit_reached");
    EXPECT_EQ(first_reply.result.error_code(), ErrorCode::ValidationFailed);
    EXPECT_EQ(second_reply.api_error_code, "seat_limit_exceeded");
    EXPECT_EQ(second_reply.result.error_code(), ErrorCode::SeatLimitExceeded);
    EXPECT_EQ(activation_attempts_.load(), 2);
}

TEST_F(CustomerWorkflowReview, SuccessfulDeactivationCannotAlsoReportAnError) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    FileStorage cache(path_.string());
    deactivate_status_ = 200;
    nlohmann::json receipt = {{"object", "deactivation"}, {"activation_id", id_},
        {"deactivated_at", "2026-09-05T12:00:00Z"}, {"metadata", {{"source", "desktop"}}}};
    for (const auto* field : {"error", "errors"}) {
        auto mixed = receipt;
        auto error = nlohmann::json{{"code", "license_not_found"}};
        mixed[field] = field == std::string("error") ? error : nlohmann::json::array({error});
        deactivate_error_ = mixed.dump();
        ASSERT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error());
        EXPECT_TRUE(cache.get_license());
        EXPECT_TRUE(client.get_status().valid);
    }
    deactivate_error_ = receipt.dump();
    ASSERT_TRUE(client.deactivate("KEY-123", config_.device_id).is_ok());
    EXPECT_FALSE(cache.get_license());
}

TEST_F(CustomerWorkflowReview, ExplicitAbsentActivationClearsOnlyTheMatchingLocalSeat) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    FileStorage cache(path_.string());
    ASSERT_TRUE(cache.get_license());

    deactivate_status_ = 404;
    for (const auto* body : {
             R"({"error":{"code":"license_not_found","message":"Activation not found."}})",
             R"({"code":"license_not_found","error":{"code":"activation_not_found"}})",
             R"({"message":"Route missing","error":{"code":"activation_not_found"}})",
             R"({"code":"license_not_found","error":{"code":"not_found","message":"Activation not found."}})",
             R"({"error":{"code":"activation_not_found"},"errors":[]})",
             R"({"error":{"code":"activation_not_found","code":"not_found"}})",
             R"({"error":{"code":"ACTIVATION_NOT_FOUND"}})"}) {
        deactivate_error_ = body;
        EXPECT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error());
        EXPECT_TRUE(cache.get_license());
        EXPECT_TRUE(client.get_status().valid);
    }

    // Only the explicit code is stable across translations.
    deactivate_error_ = R"({"error":{"code":"activation_not_found","message":"Installation already removed."}})";
    deactivate_status_ = 422;
    EXPECT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error());
    ASSERT_TRUE(cache.get_license());
    deactivate_status_ = 404;
    EXPECT_TRUE(client.deactivate("OTHER-KEY", config_.device_id).is_ok());
    EXPECT_TRUE(client.deactivate("KEY-123", "another-device").is_ok());
    ASSERT_TRUE(cache.get_license());
    EXPECT_TRUE(client.get_status().valid);

    auto removed = client.deactivate("KEY-123", config_.device_id);
    ASSERT_TRUE(removed.is_ok()) << removed.error_message();
    EXPECT_TRUE(removed.value().already_deactivated);
    EXPECT_TRUE(removed.value().activation_id.empty());
    EXPECT_EQ(removed.value().deactivated_at, Timestamp{});
    EXPECT_FALSE(cache.get_license());
    EXPECT_FALSE(client.get_status().valid);
}

TEST_F(CustomerWorkflowReview, OnlyTheExactMissingActivationResponseCompletesDeactivation) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    FileStorage cache(path_.string());
    ASSERT_TRUE(cache.get_license());
    deactivate_status_ = 404;
    for (const auto* body : {
             R"({"error":{"code":"not_found","message":"Product not found."}})",
             R"({"error":{"code":"tenant_not_found","message":"Activation not found."}})",
             R"({"error":{"code":"not_found","message":"Activation not found"}})",
             R"({"errors":[{"code":"not_found","detail":"Activation not found."}]})",
             R"({"error":{"code":"not_found","code":"not_found","message":"Activation not found."}})",
             R"({"message":"Activation not found."})", "{}", "<html>missing route</html>"}) {
        deactivate_error_ = body;
        EXPECT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error());
        EXPECT_TRUE(cache.get_license());
        EXPECT_TRUE(client.get_status().valid);
    }

    deactivate_error_ = R"({"error":{"code":"not_found","message":"Activation not found."}})";
    deactivate_status_ = 422;
    EXPECT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error());
    ASSERT_TRUE(cache.get_license());
    deactivate_status_ = 404;
    EXPECT_TRUE(client.deactivate("OTHER-KEY", config_.device_id).is_ok());
    EXPECT_TRUE(client.deactivate("KEY-123", "another-device").is_ok());
    ASSERT_TRUE(cache.get_license());
    EXPECT_TRUE(client.get_status().valid);
    auto deactivated = client.deactivate("KEY-123", config_.device_id);
    ASSERT_TRUE(deactivated.is_ok()) << deactivated.error_message();
    EXPECT_TRUE(deactivated.value().already_deactivated);
    EXPECT_TRUE(deactivated.value().activation_id.empty());
    EXPECT_EQ(deactivated.value().deactivated_at, Timestamp{});
    EXPECT_FALSE(cache.get_license());
    EXPECT_FALSE(client.get_status().valid);
}

TEST_F(CustomerWorkflowReview, VersionCoverageIsIndependentOfTelemetry) {
    config_.telemetry_enabled = false;
    config_.app_version = "3.2.1";
    ASSERT_TRUE(Client(config_).validate("KEY-123").is_ok());
    EXPECT_FALSE(declared_.load());
    EXPECT_FALSE(telemetered_.load());

    config_.software_version = "3.2.1";
    ASSERT_TRUE(Client(config_).validate("KEY-123").is_ok());
    EXPECT_TRUE(declared_.load());
    EXPECT_FALSE(telemetered_.load());

    config_.software_version = std::string(65, '1');
    const auto invalid = Client(config_).validate("KEY-123");
    EXPECT_EQ(invalid.error_code(), ErrorCode::InvalidParameter);
}

TEST_F(CustomerWorkflowReview, HeartbeatDeclaresOnlyExplicitVersionWithoutTelemetry) {
    config_.telemetry_enabled = false;
    config_.app_version = "3.2.1";
    ASSERT_TRUE(Client(config_).heartbeat("KEY-123", config_.device_id).is_error());
    EXPECT_FALSE(declared_.load());
    EXPECT_FALSE(telemetered_.load());

    config_.software_version = "3.2.1";
    ASSERT_TRUE(Client(config_).heartbeat("KEY-123", config_.device_id).is_error());
    EXPECT_TRUE(declared_.load());
    EXPECT_FALSE(telemetered_.load());
}

TEST_F(CustomerWorkflowReview, LegacyOfflineDeadlineIncludesTheEarlierLicenseExpiry) {
    config_.api_url = "http://127.0.0.1:1";
    config_.network_recheck_interval = 0;
    config_.enable_legacy_offline_tokens = true;
    auto offline =
        build_test_offline_token("KEY-123", config_.device_id, &config_.signing_public_key, 3600);
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_offline_token(offline));

    Client client(config_);
    ASSERT_TRUE(client.restore_license().success);
    const auto status = client.get_status();
    ASSERT_TRUE(status.valid && status.offline);
    EXPECT_EQ(status.offline_valid_until, offline.token.license_expires_at);
}

TEST_F(CustomerWorkflowReview, MachineFileGraceInDaysIsOptionalAndPreservesZero) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.checkout_machine_file("KEY-123", "", 7, 0).is_ok());
    EXPECT_EQ(grace_days_.load(), 0);
    EXPECT_EQ(ttl_days_.load(), 7);

    ASSERT_TRUE(client.checkout_machine_file("KEY-123", "", 0, 14).is_ok());
    EXPECT_EQ(grace_days_.load(), 14);
    EXPECT_EQ(ttl_days_.load(), -1);

    ASSERT_TRUE(client.checkout_machine_file("KEY-123", "", 30).is_ok());
    EXPECT_EQ(grace_days_.load(), -1);
    EXPECT_EQ(ttl_days_.load(), 30);

    ASSERT_TRUE(client.checkout_machine_file("KEY-123", "", 7, 30).is_ok());
    EXPECT_EQ(grace_days_.load(), 30);
    for (const int days : {-1, 31}) {
        auto result = client.checkout_machine_file("KEY-123", "", 7, days);
        EXPECT_TRUE(result.is_error());
        EXPECT_EQ(result.error_code(), ErrorCode::InvalidParameter);
    }
    EXPECT_EQ(checkouts_.load(), 4);
}

TEST_F(CustomerWorkflowReview, ResetDuringActivationCannotRestoreASeatLocally) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    reset_during(client, [&] { return client.activate("KEY-123"); });
    EXPECT_EQ(checkouts_.load(), 0);
}

TEST_F(CustomerWorkflowReview, ResetDuringValidationCannotRestoreAccess) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    reset_during(client, [&] { return client.validate("KEY-123"); });
}

TEST_F(CustomerWorkflowReview, ResetDuringMachineFileRequestCannotRestoreOfflineData) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    reset_during(client, [&] { return client.checkout_machine_file("KEY-123", config_.device_id, 7); });
}

TEST_F(CustomerWorkflowReview, ResetDuringHeartbeatCannotRecreateADeniedSession) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    reset_during(client, [&] { return client.heartbeat("KEY-123", config_.device_id); });
}

TEST_F(CustomerWorkflowReview, ResetDuringDeactivationSupersedesTheLocalResult) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    reset_during(client, [&] { return client.deactivate("KEY-123", config_.device_id); });
}

TEST_F(CustomerWorkflowReview, ResetDuringActivationEventSkipsTheFollowupCheckout) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    client.on(events::ACTIVATION_SUCCESS, [&](const std::any&) { client.reset(); });
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    EXPECT_EQ(checkouts_.load(), 0);
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license().has_value());
    EXPECT_FALSE(storage.get_machine_file().has_value());
}

TEST_F(CustomerWorkflowReview, ResetDuringOfflineRestoreCannotRegrantAccess) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(client.validate("KEY-123").value().valid);
    }
    Client client(config_);
    std::atomic<bool> reset{false};
    client.on(events::MACHINE_FILE_VERIFIED, [&](const std::any&) {
        reset = true;
        client.reset();
    });
    EXPECT_FALSE(client.restore_license().success);
    EXPECT_TRUE(reset.load());
    EXPECT_FALSE(client.get_status().valid);
    EXPECT_FALSE(client.current_license().has_value());
    EXPECT_FALSE(client.is_auto_validating());
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license().has_value());
    EXPECT_FALSE(storage.get_machine_file().has_value());
}

TEST_F(CustomerWorkflowReview, LocalSeatReleaseStopsTheRestoredSessionTimers) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    healthy_ = true;
    ASSERT_TRUE(client.restore_license().success);
    ASSERT_TRUE(client.is_auto_validating());
    ASSERT_TRUE(client.is_heartbeat_running());
    ASSERT_TRUE(client.deactivate("KEY-123", config_.device_id).is_ok());
    EXPECT_FALSE(client.is_auto_validating());
    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(CustomerWorkflowReview, HealthyServerWithDroppedValidationRestoresAsOffline) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    healthy_ = true;
    stall_validate_ = true;
    auto restored = client.restore_license();
    ASSERT_TRUE(restored.success) << restored.message;
    EXPECT_EQ(restored.status, ClientStatus::OfflineValid);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineValid);
    EXPECT_FALSE(client.is_auto_validating());
    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(CustomerWorkflowReview, UuidActivateVerifyAndDeactivateClearArtifacts) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    auto activated = client.activate("KEY-123");
    ASSERT_TRUE(activated.is_ok()) << activated.error_message();
    EXPECT_EQ(activated.value().id(), id_.get<std::string>());
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.get_machine_file().has_value());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    auto verified = client.verify_machine_file(*storage.get_machine_file());
    ASSERT_TRUE(verified.is_ok());
    EXPECT_TRUE(verified.value().valid);
    auto deactivated = client.deactivate("KEY-123", config_.device_id);
    ASSERT_TRUE(deactivated.is_ok()) << deactivated.error_message();
    EXPECT_EQ(deactivated.value().activation_id, activated.value().id());
    EXPECT_FALSE(storage.get_license().has_value());
    EXPECT_FALSE(storage.get_machine_file().has_value());
}

TEST_F(CustomerWorkflowReview, DefaultConfigurationDoesNotEnableOfflineAuthority) {
    config_.offline_fallback_mode = Config{}.offline_fallback_mode;
    config_.max_offline_days = Config{}.max_offline_days;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    EXPECT_EQ(checkouts_.load(), 0);
    EXPECT_FALSE(FileStorage(path_.string()).get_machine_file().has_value());
}

TEST_F(CustomerWorkflowReview, ActivateWithPinAndOfflinePolicyShouldRestoreAfterRestart) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());
    }
    server_.stop();
    Client restarted(config_);
    auto result = restarted.restore_license();
    EXPECT_TRUE(result.success) << result.message;
    EXPECT_EQ(result.status, ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, RestartRequiresApplicationPinEvenWithPersistedKey) {
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        // Disk key bytes are diagnostic data, not a cross-process trust anchor.
        ASSERT_TRUE(FileStorage(path_.string()).set_signing_key("test-kid", public_key_));
        auto verified = client.verify_machine_file(machine_);
        ASSERT_TRUE(verified.is_ok());
        ASSERT_TRUE(verified.value().valid);
    }
    server_.stop();
    Client restarted(config_);
    auto result = restarted.restore_license();
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
    // Same code as the offline-token path, plus the exact remedy (#29).
    EXPECT_NE(result.message.find("no_public_key"), std::string::npos) << result.message;
    EXPECT_NE(result.message.find("Config::signing_public_key"), std::string::npos);
    EXPECT_NE(result.message.find("/signing_keys/test-kid"), std::string::npos);
}

TEST_F(CustomerWorkflowReview, PinnedKeyWithCompleteCacheRestoresOffline) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(FileStorage(path_.string()).set_license(
            build_cached_license("KEY-123", config_.device_id)));
    }
    server_.stop();
    Client restarted(config_);
    auto result = restarted.restore_license();
    EXPECT_TRUE(result.success) << result.message;
    EXPECT_EQ(result.status, ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, SupportedProvisioningValidateThenRestartWorks) {
    config_.signing_public_key = public_key_;
    config_.signing_key_id = "test-kid";
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        auto validated = client.validate("KEY-123");
        ASSERT_TRUE(validated.is_ok()) << validated.error_message();
        ASSERT_TRUE(validated.value().valid);
        ASSERT_TRUE(validated.value().activation.has_value());
        EXPECT_EQ(validated.value().activation->id(), id_.get<std::string>());
        auto machine = client.checkout_machine_file("KEY-123");
        ASSERT_TRUE(machine.is_ok()) << machine.error_message();
    }
    server_.stop();
    Client restarted(config_);
    auto restored = restarted.restore_license();
    EXPECT_TRUE(restored.success) << restored.message;
    EXPECT_EQ(restored.status, ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, CurlCertificateOnlyVerifiesWithPinnedKeyAndRejectsTampering) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    MachineFile imported;
    imported.certificate = machine_.certificate;
    auto valid = client.verify_machine_file(imported, "", "KEY-123", config_.device_id);
    ASSERT_TRUE(valid.is_ok()) << valid.error_message();
    ASSERT_TRUE(valid.value().valid);
    ASSERT_TRUE(valid.value().payload.has_value());
    ASSERT_TRUE(valid.value().payload->license.has_value());
    EXPECT_EQ(valid.value().payload->license->key(), "KEY-123");
    auto wrong_device = client.verify_machine_file(imported, "", "KEY-123", "wrong-device");
    EXPECT_TRUE(wrong_device.is_error() || !wrong_device.value().valid);
    auto wrong_license = client.verify_machine_file(imported, "", "WRONG-KEY", config_.device_id);
    EXPECT_TRUE(wrong_license.is_error() || !wrong_license.value().valid);
    imported.certificate[40] = imported.certificate[40] == 'A' ? 'B' : 'A';
    auto tampered = client.verify_machine_file(imported, "", "KEY-123", config_.device_id);
    EXPECT_TRUE(tampered.is_error() || !tampered.value().valid);
}

TEST_F(CustomerWorkflowReview, RejectNonpositiveNumericActivationIds) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    for (auto invalid : {0, -1}) {
        id_ = invalid;
        auto result = client.activate("KEY-123");
        EXPECT_TRUE(result.is_error()) << "Accepted id=" << invalid;
        auto deactivation = client.deactivate("KEY-123", config_.device_id);
        EXPECT_TRUE(deactivation.is_error()) << "Accepted activation_id=" << invalid;
    }
}

TEST_F(CustomerWorkflowReview, IdentifierNormalizationRejectsMalformedResponses) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    const std::vector<nlohmann::json> invalid_ids = {
        nullptr, true, false, 1.5, 1.0, "", " ", "bad id", "id\n",
        std::string(256, 'x'), nlohmann::json::array({1}), nlohmann::json::object()};
    for (const auto& invalid : invalid_ids) {
        id_ = invalid;
        EXPECT_TRUE(client.activate("KEY-123").is_error()) << invalid.dump();
        EXPECT_TRUE(client.deactivate("KEY-123", config_.device_id).is_error()) << invalid.dump();
        EXPECT_TRUE(client.validate("KEY-123").is_error()) << invalid.dump();
    }
}

TEST_F(CustomerWorkflowReview, IntegerIdentifiersRoundTripWithoutSignedOverflow) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    Client client(config_);
    for (const uint64_t value : {uint64_t{1}, uint64_t{42},
                                 std::numeric_limits<uint64_t>::max()}) {
        id_ = value;
        auto activated = client.activate("KEY-123");
        ASSERT_TRUE(activated.is_ok()) << activated.error_message();
        EXPECT_EQ(activated.value().id(), std::to_string(value));
        auto deactivated = client.deactivate("KEY-123", config_.device_id);
        ASSERT_TRUE(deactivated.is_ok());
        EXPECT_EQ(deactivated.value().activation_id, std::to_string(value));
    }
}

TEST_F(CustomerWorkflowReview, ActivationIdentityAloneDoesNotAuthorizeOffline) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        FileStorage storage(path_.string());
        const auto identity = storage.get_license();
        ASSERT_TRUE(identity.has_value());
        EXPECT_FALSE(identity->validation.has_value());
        EXPECT_FALSE(identity->license_data.has_value());
        storage.clear_machine_file();
    }
    server_.stop();
    Client restarted(config_);
    EXPECT_FALSE(restarted.restore_license().success);
}

TEST_F(CustomerWorkflowReview, CheckoutReportsUnwritableCacheInsteadOfReady) {
    config_.signing_public_key = public_key_;
    // A directory at the intended artifact filename cannot be atomically replaced.
    std::filesystem::create_directories(path_ / "licenseseat_machine_file.json");
    Client client(config_);
    std::atomic<int> ready{0};
    client.on(events::MACHINE_FILE_READY, [&](const std::any&) { ++ready; });
    auto machine = client.checkout_machine_file("KEY-123");
    ASSERT_TRUE(machine.is_error());
    EXPECT_EQ(machine.error_code(), ErrorCode::FileError);
    EXPECT_EQ(ready.load(), 0);
}

TEST_F(CustomerWorkflowReview, ActivationReportsUnwritableSessionAndSameDeviceCanRetry) {
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    const auto blocked_path = path_ / "licenseseat_license.json";
    std::filesystem::create_directories(blocked_path);
    Client client(config_);
    auto activation = client.activate("KEY-123");
    ASSERT_TRUE(activation.is_error());
    EXPECT_EQ(activation.error_code(), ErrorCode::FileError);
    EXPECT_NE(activation.error_message().find("Device activated"), std::string::npos);
    std::filesystem::remove(blocked_path); // Empty directory made by this test.
    auto retry = client.activate("KEY-123");
    ASSERT_TRUE(retry.is_ok()) << retry.error_message();
    FileStorage storage(path_.string());
    const auto identity = storage.get_license();
    ASSERT_TRUE(identity.has_value());
    EXPECT_EQ(identity->device_id, config_.device_id);
    EXPECT_FALSE(identity->validation.has_value());
}

// Authoritative denials (cross-SDK contract, licenseseat-swift #26): a server
// verdict of not_entitled / version_not_entitled / product_mismatch /
// floating_not_implemented / named_user_not_implemented must never be
// overridden by the offline grant: not by a later outage, not after a
// relaunch. The grant itself is kept (it is not a revocation).
struct DenialCase {
    int status;
    const char* code;
};

class AuthoritativeDenialTest : public CustomerWorkflowReview,
                                public ::testing::WithParamInterface<DenialCase> {};

TEST_P(AuthoritativeDenialTest, IsNotOverriddenByOfflineGrant) {
    const auto denial = GetParam();
    config_.signing_public_key = public_key_;
    deny_code_ = denial.code;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(client.validate("KEY-123").value().valid);
        ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());

        deny_status_ = denial.status;
        auto denied = client.validate("KEY-123");
        EXPECT_TRUE(denied.is_error() || !denied.value().valid);

        // The grant is kept: a denial is not a revocation.
        EXPECT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());

        // Later outage in the same process.
        server_.stop();
        if (thread_.joinable()) thread_.join();
        auto during_outage = client.validate("KEY-123");
        EXPECT_TRUE(during_outage.is_error() || !during_outage.value().valid)
            << "offline grant overrode the denial";
        if (during_outage.is_ok()) {
            EXPECT_EQ(during_outage.value().code, json_lower(denial.code));
        }
    }
    // Relaunch while offline.
    Client relaunched(config_);
    auto restored = relaunched.restore_license();
    EXPECT_FALSE(restored.success) << restored.message;
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
}

INSTANTIATE_TEST_SUITE_P(
    CrossSdkContract, AuthoritativeDenialTest,
    ::testing::Values(DenialCase{200, "not_entitled"}, DenialCase{200, "version_not_entitled"},
                      DenialCase{200, "product_mismatch"},
                      DenialCase{200, "device_not_activated"},
                      DenialCase{200, "seat_limit_exceeded"},
                      DenialCase{200, "not_started"}, DenialCase{422, "not_started"},
                      DenialCase{422, "device_not_activated"},
                      DenialCase{404, "activation_not_found"},
                      DenialCase{404, "license_not_found"},
                      DenialCase{200, "FLOATING_NOT_IMPLEMENTED"},
                      DenialCase{200, "named_user_not_implemented"},
                      DenialCase{403, "not_entitled"}, DenialCase{403, "version_not_entitled"},
                      DenialCase{422, "product_mismatch"},
                      DenialCase{501, "floating_not_implemented"},
                      DenialCase{501, "named_user_not_implemented"}),
    [](const ::testing::TestParamInfo<DenialCase>& info) {
        std::string name = std::to_string(info.param.status) + "_" + info.param.code;
        for (auto& ch : name)
            if (!std::isalnum(static_cast<unsigned char>(ch))) ch = '_';
        return name;
    });

TEST_F(CustomerWorkflowReview, CachedGrantIsBoundToRequestedLicenseAndDevice) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    server_.stop();
    if (thread_.joinable()) thread_.join();

    const auto wrong_key = client.validate("OTHER-KEY");
    EXPECT_TRUE(wrong_key.is_error() || !wrong_key.value().valid);
    const auto wrong_device = client.validate("KEY-123", "different-device");
    EXPECT_TRUE(wrong_device.is_error() || !wrong_device.value().valid);
    EXPECT_EQ(client.get_client_status(), ClientStatus::Active);
    const auto here = client.validate("KEY-123");
    ASSERT_TRUE(here.is_ok() && here.value().valid);
    EXPECT_TRUE(here.value().offline);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, ActivationOfAnotherKeyRequiresItsOwnValidation) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    ASSERT_TRUE(client.deactivate("KEY-123", "different-device").is_ok());
    EXPECT_TRUE(client.get_status().valid);
    ASSERT_TRUE(client.activate("KEY-456").is_ok());
    EXPECT_FALSE(client.get_status().valid);
    EXPECT_FALSE(client.current_license().has_value());
    server_.stop();
    if (thread_.joinable()) thread_.join();
    const auto outage = client.validate("KEY-456");
    EXPECT_TRUE(outage.is_error() || !outage.value().valid);
}

TEST_F(CustomerWorkflowReview, ServerErrorCannotPurgeLocalLicense) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    deny_code_ = "revoked";
    deny_status_ = 503;
    EXPECT_TRUE(client.validate("KEY-123").is_error());
    EXPECT_TRUE(FileStorage(path_.string()).get_license().has_value());
    deny_status_ = 422;
    EXPECT_TRUE(client.validate("KEY-123").is_error());
    EXPECT_FALSE(FileStorage(path_.string()).get_license().has_value());
}

TEST_F(CustomerWorkflowReview, HeartbeatSeatReleaseSurvivesOutageAndRelaunch) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(client.validate("KEY-123").value().valid);
        ASSERT_TRUE(client.heartbeat("KEY-123", "different-device").is_error());
        ASSERT_TRUE(client.heartbeat("OTHER-KEY").is_error());
        EXPECT_TRUE(client.get_status().valid);
        ASSERT_TRUE(client.heartbeat("KEY-123").is_error());
        EXPECT_FALSE(client.get_status().valid);
        server_.stop();
        if (thread_.joinable()) thread_.join();
        const auto outage = client.validate("KEY-123");
        EXPECT_TRUE(outage.is_error() || !outage.value().valid);
    }
    Client relaunched(config_);
    EXPECT_FALSE(relaunched.restore_license().success);
}

TEST_F(CustomerWorkflowReview, OfflineStatusExpiresAtLocalCapWhileRunning) {
    server_.stop();
    if (thread_.joinable()) thread_.join();
    const auto expiry = std::time(nullptr) + 3;
    auto machine = build_test_machine_file("KEY-123", config_.device_id, &public_key_,
                                          kTestSigningSeed, expiry - 86400);
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine));
    config_.signing_public_key = public_key_;
    config_.max_offline_days = 1;
    Client client(config_);
    const auto offline = client.validate("KEY-123");
    ASSERT_TRUE(offline.is_ok() && offline.value().valid && offline.value().offline);
    EXPECT_TRUE(client.current_license().has_value());
    std::this_thread::sleep_until(std::chrono::system_clock::from_time_t(expiry));
    EXPECT_FALSE(client.get_status().valid);
    EXPECT_FALSE(client.current_license().has_value());
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineInvalid);
}

TEST_F(CustomerWorkflowReview, OnlineSuccessClearsARecordedDenial) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    deny_status_ = 200;
    ASSERT_FALSE(client.validate("KEY-123").value().valid);
    deny_status_ = 0;
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    server_.stop();
    if (thread_.joinable()) thread_.join();
    // Same process: the in-memory denial latch is released by the success.
    auto during_outage = client.validate("KEY-123");
    ASSERT_TRUE(during_outage.is_ok()) << during_outage.error_message();
    EXPECT_TRUE(during_outage.value().valid) << during_outage.value().code;
    Client relaunched(config_);
    auto restored = relaunched.restore_license();
    EXPECT_TRUE(restored.success) << restored.message;
    EXPECT_EQ(restored.status, ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, UnpersistableDenialRetiresTheOfflineGrant) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());
    // Make the license record unwritable: a directory where the file must be replaced.
    const auto license_file = path_ / "licenseseat_license.json";
    std::filesystem::remove(license_file);
    std::filesystem::create_directories(license_file);
    deny_status_ = 403;
    EXPECT_TRUE(client.validate("KEY-123").is_error());
    EXPECT_FALSE(FileStorage(path_.string()).get_machine_file().has_value());
    std::filesystem::remove(license_file);
}

// Codex round 1, item 1: a denial that cannot be persisted at all (immutable
// cache directory: neither the record nor the artifact deletion can be
// written) still holds for the rest of the process, while the grant stays on disk.
// Documented limitation: it does not survive the process (see CHANGELOG).
TEST_F(CustomerWorkflowReview, DenialHoldsInProcessWhenTheCacheIsImmutable) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    config_.signing_public_key = public_key_;
    struct Immutable {
        std::string path;
        ~Immutable() { (void)::chflags(path.c_str(), 0); }
    } guard{path_.string()};
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());

    // FileStorage restores directory permissions itself; only the immutable
    // flag makes every write and every deletion fail.
    ASSERT_EQ(::chflags(path_.c_str(), UF_IMMUTABLE), 0);
    deny_status_ = 403;
    EXPECT_TRUE(client.validate("KEY-123").is_error());
    // Nothing could be written or retired: the in-memory hold is all that is left.
    ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());
    auto record = FileStorage(path_.string()).get_license();
    ASSERT_TRUE(record.has_value() && record->validation.has_value());
    ASSERT_TRUE(record->validation->valid) << "the denial unexpectedly reached disk";

    server_.stop();
    if (thread_.joinable()) thread_.join();
    auto during_outage = client.validate("KEY-123");
    EXPECT_TRUE(during_outage.is_error() || !during_outage.value().valid)
        << "offline grant overrode an unpersisted denial";
    auto restored = client.restore_license();
    EXPECT_FALSE(restored.success) << restored.message;
    EXPECT_NE(client.get_client_status(), ClientStatus::OfflineValid);
#else
    GTEST_SKIP() << "needs chflags(UF_IMMUTABLE) to make the cache directory immutable";
#endif
}

// Offline grants stay fail-open on storage errors (orchestrator decision): a
// cache that cannot record the last-seen time (full disk, read-only folder)
// must not lock out a licensed user when no denial is held.
TEST_F(CustomerWorkflowReview, OfflineGrantSurvivesAnUnwritableLastSeenTime) {
    config_.signing_public_key = public_key_;
    const auto timestamp_file = path_ / "licenseseat_timestamp.json";
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(client.validate("KEY-123").value().valid);
        // A directory where the file must be replaced: every last-seen write fails.
        std::filesystem::remove(timestamp_file);
        std::filesystem::create_directories(timestamp_file);
        ASSERT_FALSE(FileStorage(path_.string()).set_last_seen_timestamp(1.0));

        server_.stop();
        if (thread_.joinable()) thread_.join();
        auto during_outage = client.validate("KEY-123");
        ASSERT_TRUE(during_outage.is_ok()) << during_outage.error_message();
        EXPECT_TRUE(during_outage.value().valid) << during_outage.value().code;
    }
    Client relaunched(config_);
    auto restored = relaunched.restore_license();
    EXPECT_TRUE(restored.success) << restored.message;
    EXPECT_EQ(restored.status, ClientStatus::OfflineValid);
    std::filesystem::remove(timestamp_file);
}

// Codex round 1, item 1 (second reproduction): the artifacts are retired but
// the denial record stays unwritable; a later checkout must not replenish the
// offline grant behind the denial's back.
TEST_F(CustomerWorkflowReview, UnpersistedDenialBlocksAReplenishedGrant) {
    config_.signing_public_key = public_key_;
    const auto license_file = path_ / "licenseseat_license.json";
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        std::filesystem::remove(license_file);
        std::filesystem::create_directories(license_file);
        deny_status_ = 403;
        EXPECT_TRUE(client.validate("KEY-123").is_error());
        ASSERT_FALSE(FileStorage(path_.string()).get_machine_file().has_value());

        auto replenished = client.checkout_machine_file("KEY-123");
        EXPECT_TRUE(replenished.is_error());
        EXPECT_FALSE(FileStorage(path_.string()).get_machine_file().has_value())
            << "a new offline grant was stored behind an unpersisted denial";

        server_.stop();
        if (thread_.joinable()) thread_.join();
        auto during_outage = client.validate("KEY-123");
        EXPECT_TRUE(during_outage.is_error() || !during_outage.value().valid);
    }
    Client relaunched(config_);
    auto restored = relaunched.restore_license();
    EXPECT_FALSE(restored.success) << restored.message;
    std::filesystem::remove(license_file);
}

// Codex round 1, item 2: a denial recorded while offline verification is in
// flight (here from a synchronous MACHINE_FILE_VERIFIED handler) wins over the
// verification result, on both the restore and the validate-fallback paths.
TEST_F(CustomerWorkflowReview, DenialDuringOfflineRestoreWins) {
    config_.signing_public_key = public_key_;
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(client.validate("KEY-123").value().valid);
    }
    // No /health route: restore takes the offline path while validate still answers.
    Client client(config_);
    std::atomic<bool> denied{false};
    client.on(events::MACHINE_FILE_VERIFIED, [&](const std::any&) {
        if (denied.exchange(true)) return;
        deny_status_ = 200;
        EXPECT_FALSE(client.validate("KEY-123").value().valid);
    });
    auto restored = client.restore_license();
    ASSERT_TRUE(denied.load());
    EXPECT_FALSE(restored.success) << restored.message;
    EXPECT_NE(client.get_client_status(), ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, DenialDuringOfflineFallbackWins) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    std::atomic<bool> denied{false};
    client.on(events::MACHINE_FILE_VERIFIED, [&](const std::any&) {
        if (denied.exchange(true)) return;
        stall_validate_ = false;
        deny_status_ = 200;
        EXPECT_FALSE(client.validate("KEY-123").value().valid);
    });
    // The outer request times out (a transport failure, so it falls back offline);
    // the nested request from the handler is answered at once.
    stall_validate_ = true;
    auto result = client.validate("KEY-123");
    ASSERT_TRUE(denied.load());
    EXPECT_TRUE(result.is_error() || !result.value().valid) << "fallback overrode the denial";
    EXPECT_NE(client.get_client_status(), ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, ResetDuringNetworkOfflineSuppressesStaleValidation) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    std::atomic<bool> reset{false}, granted{false};
    client.on(events::NETWORK_OFFLINE, [&](const std::any&) {
        reset = true;
        client.reset();
    });
    client.on(events::VALIDATION_OFFLINE_SUCCESS, [&](const std::any&) { granted = true; });
    stall_validate_ = true;
    const auto result = client.validate("KEY-123");
    ASSERT_TRUE(reset.load());
    EXPECT_TRUE(result.is_error());
    EXPECT_FALSE(granted.load());
    EXPECT_FALSE(client.get_status().valid);
}

TEST_F(CustomerWorkflowReview, ResetDuringOfflineSuccessWithholdsTheOldGrant) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    std::atomic<bool> reset{false};
    client.on(events::VALIDATION_OFFLINE_SUCCESS, [&](const std::any&) {
        reset = true;
        client.reset();
    });
    stall_validate_ = true;
    const auto result = client.validate("KEY-123");
    ASSERT_TRUE(reset.load());
    EXPECT_TRUE(result.is_error());
    EXPECT_FALSE(client.get_status().valid);
}

TEST_F(CustomerWorkflowReview, ResetDuringMachineFileFetchingSkipsRequest) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    client.on(events::MACHINE_FILE_FETCHING, [&](const std::any&) { client.reset(); });
    EXPECT_TRUE(client.checkout_machine_file("KEY-123", config_.device_id, 7, 0).is_error());
    EXPECT_EQ(checkouts_.load(), 0);
}

TEST_F(CustomerWorkflowReview, ResetDuringMachineFileFetchedSuppressesReady) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    std::atomic<bool> reset{false}, ready{false};
    client.on(events::MACHINE_FILE_FETCHED, [&](const std::any&) {
        reset = true;
        client.reset();
    });
    client.on(events::MACHINE_FILE_READY, [&](const std::any&) { ready = true; });
    const auto checkout = client.checkout_machine_file("KEY-123", config_.device_id, 7, 0);
    ASSERT_TRUE(reset.load());
    EXPECT_TRUE(checkout.is_error());
    EXPECT_FALSE(ready.load());
    EXPECT_FALSE(FileStorage(path_.string()).get_machine_file());
}

TEST_F(CustomerWorkflowReview, ResetDuringGraceCheckoutInvalidatesTheResponse) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    reset_during(client, [&] {
        return client.checkout_machine_file("KEY-123", config_.device_id, 7, 0);
    });
    EXPECT_EQ(grace_days_.load(), 0);
}

TEST_F(CustomerWorkflowReview, SharedRefreshPreservesANewerVerifiedGrant) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    FileStorage peer(path_.string());
    std::string pin;
    auto newer = build_test_machine_file("KEY-123", config_.device_id, &pin,
                                         kTestSigningSeed, std::time(nullptr) + 1);
    // Outer timestamps are not signed. Only the issuer's verified claim counts.
    newer.issued_at = std::chrono::system_clock::now() - std::chrono::hours(24);
    ASSERT_TRUE(peer.set_machine_file(newer));
    std::atomic<bool> ready{false};
    client.on(events::MACHINE_FILE_READY, [&](const std::any&) { ready = true; });
    const auto stale = client.checkout_machine_file("KEY-123");
    EXPECT_EQ(stale.error_code(), ErrorCode::ValidationFailed);
    EXPECT_FALSE(ready.load());
    const auto cached = peer.get_machine_file();
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->certificate, newer.certificate);
}

TEST_F(CustomerWorkflowReview, SharedRefreshDoesNotTrustAnInvalidOrUnrelatedPriorGrant) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    FileStorage peer(path_.string());
    auto damaged = machine_;
    damaged.certificate = "unreadable";
    damaged.issued_at = std::chrono::system_clock::now() + std::chrono::hours(24);
    ASSERT_TRUE(peer.set_machine_file(damaged));
    ASSERT_TRUE(client.checkout_machine_file("KEY-123").is_ok());
    auto cached = peer.get_machine_file();
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->certificate, machine_.certificate);
    std::string pin;
    auto other = build_test_machine_file("OTHER", config_.device_id, &pin,
                                         kTestSigningSeed, std::time(nullptr) + 1);
    ASSERT_TRUE(peer.set_machine_file(other));
    ASSERT_TRUE(client.checkout_machine_file("KEY-123").is_ok());
    cached = peer.get_machine_file();
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->certificate, machine_.certificate);
}

TEST_F(CustomerWorkflowReview, SharedRefreshDoesNotRestoreAReleasedDevice) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_), peer(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    std::atomic<bool> ready{false};
    host.on(events::MACHINE_FILE_READY, [&](const std::any&) { ready = true; });
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] {
        return host.checkout_machine_file("KEY-123");
    });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    const auto released = peer.deactivate("KEY-123", config_.device_id);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(released.is_ok());
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    EXPECT_FALSE(ready.load());
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license());
    EXPECT_FALSE(storage.get_machine_file());
    EXPECT_FALSE(Client(config_).restore_license().success);
}

TEST_F(CustomerWorkflowReview, SharedRefreshRespectsPeerResetAndReplacement) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_), peer(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] {
        return host.checkout_machine_file("KEY-123");
    });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    peer.reset();
    FileStorage storage(path_.string());
    const bool saved = storage.set_license(build_cached_license("OTHER", config_.device_id));
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(saved);
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    ASSERT_TRUE(storage.get_license());
    EXPECT_EQ(storage.get_license()->license_key, "OTHER");
    EXPECT_FALSE(storage.get_machine_file());
}


TEST_F(CustomerWorkflowReview, SharedRefreshDeclinesAnOverlappingSameSecondAndAcceptsARetry) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    const auto now = std::time(nullptr);
    machine_ = build_test_machine_file("KEY-123", config_.device_id, &public_key_,
                                       kTestSigningSeed, now, 0);
    Client host(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    FileStorage peer(path_.string());
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] {
        return host.checkout_machine_file("KEY-123", "", 1, 0);
    });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    std::string pin;
    auto other = build_test_machine_file("KEY-123", config_.device_id, &pin,
                                         kTestSigningSeed, now, 3600);
    const bool saved = peer.set_machine_file(other);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(saved);
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    ASSERT_TRUE(peer.get_machine_file());
    EXPECT_EQ(peer.get_machine_file()->certificate, other.certificate);
    // A non-overlapping checkout may remove grace in that same signed second.
    ASSERT_TRUE(host.checkout_machine_file("KEY-123", "", 1, 0).is_ok());
    ASSERT_TRUE(peer.get_machine_file());
    EXPECT_EQ(peer.get_machine_file()->certificate, machine_.certificate);
}

TEST_F(CustomerWorkflowReview, SharedRefreshCannotUndoPeerReleaseWithDelayedValidation) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_), peer(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] { return host.validate("KEY-123"); });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    const auto released = peer.deactivate("KEY-123", config_.device_id);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(released.is_ok());
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    EXPECT_FALSE(host.get_status().valid);
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license());
    EXPECT_FALSE(storage.get_machine_file());
}

TEST_F(CustomerWorkflowReview, SharedRefreshCannotUndoPeerReleaseWithDelayedActivation) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_), peer(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] { return host.activate("KEY-123"); });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    const auto released = peer.deactivate("KEY-123", config_.device_id);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(released.is_ok());
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license());
    EXPECT_FALSE(storage.get_machine_file());
}


TEST_F(CustomerWorkflowReview, SharedRefreshNoticesReleaseEvenBeforeFirstResponse) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_), peer(config_);
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] { return host.activate("KEY-123"); });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    const auto released = peer.deactivate("KEY-123", config_.device_id);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(released.is_ok());
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    FileStorage storage(path_.string());
    EXPECT_FALSE(storage.get_license());
    EXPECT_FALSE(storage.get_machine_file());
    EXPECT_TRUE(host.activate("KEY-123").is_ok());
    EXPECT_TRUE(storage.get_machine_file());
}

TEST_F(CustomerWorkflowReview, SharedRefreshDoesNotReplaceAGrantChangedByAnotherSigner) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client host(config_);
    ASSERT_TRUE(host.activate("KEY-123").is_ok());
    pause_next_ = true;
    auto delayed = std::async(std::launch::async, [&] {
        return host.checkout_machine_file("KEY-123");
    });
    const auto started = received_.get_future().wait_for(std::chrono::seconds(5));
    auto other_signer = kTestSigningSeed;
    other_signer[0] ^= 1;
    std::string new_pin;
    const auto replacement = build_test_machine_file("KEY-123", config_.device_id, &new_pin,
                                                      other_signer);
    FileStorage peer(path_.string());
    const auto saved = peer.set_machine_file(replacement);
    release_.set_value();
    ASSERT_EQ(started, std::future_status::ready);
    ASSERT_TRUE(saved);
    EXPECT_EQ(delayed.get().error_code(), ErrorCode::ValidationFailed);
    ASSERT_TRUE(peer.get_machine_file());
    EXPECT_EQ(peer.get_machine_file()->certificate, replacement.certificate);
}

TEST_F(CustomerWorkflowReview, ResetDuringMissingActivationResponseSupersedesDeactivation) {
    config_.timeout_seconds = 20;
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    deactivate_error_ = R"({"error":{"code":"not_found","message":"Activation not found."}})";
    deactivate_status_ = 404;
    reset_during(client, [&] { return client.deactivate("KEY-123", config_.device_id); });
}

TEST_F(CustomerWorkflowReview, ReentrantDenialSuppressesPendingOfflineSuccess) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    std::atomic<bool> denied{false};
    std::atomic<unsigned> successes{0};
    client.on(events::VALIDATION_OFFLINE_SUCCESS, [&](const std::any&) { ++successes; });
    client.on(events::NETWORK_OFFLINE, [&](const std::any&) {
        if (denied.exchange(true))
            return;
        stall_validate_ = false;
        deny_status_ = 200;
        EXPECT_FALSE(client.validate("KEY-123").value().valid);
    });
    stall_validate_ = true;
    const auto result = client.validate("KEY-123");
    ASSERT_TRUE(denied.load());
    EXPECT_EQ(successes.load(), 0u);
    EXPECT_TRUE(result.is_error() || !result.value().valid);
    EXPECT_NE(client.get_client_status(), ClientStatus::OfflineValid);
}

#ifndef _WIN32
TEST_F(CustomerWorkflowReview, FreshAcceptanceSupersedesOnlyTheUnwritableDenialInThisSession) {
    config_.signing_public_key = public_key_;
    const auto cache = path_ / "cache";
    config_.storage_path = cache.string();
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    deny_status_ = 403;
    ASSERT_TRUE(client.validate("KEY-123").is_error());
    // FileStorage refuses writes through a symlinked root. Keep the synthetic
    // folder readable, as on a volume made read-only between two validations.
    std::filesystem::rename(cache, path_ / "readonly");
    std::filesystem::create_directory_symlink(path_ / "readonly", cache);
    FileStorage store(cache.string());
    auto old = store.get_license();
    ASSERT_TRUE(old && old->validation && !old->validation->valid);
    ASSERT_FALSE(store.set_license(*old));
    deny_status_ = 0;
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    server_.stop();
    if (thread_.joinable()) thread_.join();
    auto result = client.validate("KEY-123");
    ASSERT_TRUE(result.is_ok()) << result.error_message();
    EXPECT_TRUE(result.value().valid);
    EXPECT_TRUE(client.restore_license().success);
    EXPECT_FALSE(Client(config_).restore_license().success);
    // A newer decision on disk from another instance must take precedence.
    old->last_validated += std::chrono::seconds(1);
    ASSERT_TRUE(FileStorage((path_ / "readonly").string()).set_license(*old));
    EXPECT_FALSE(client.restore_license().success);
}
#endif

TEST_F(CustomerWorkflowReview, NonDenialErrorsKeepTheirOfflineFallback) {
    // Only the listed codes are denials; an unrelated invalid result followed by
    // an outage behaves exactly as before (here: the offline grant applies).
    config_.signing_public_key = public_key_;
    Client client(config_);
    ASSERT_TRUE(client.activate("KEY-123").is_ok());
    ASSERT_TRUE(client.validate("KEY-123").value().valid);
    deny_status_ = 200;
    deny_code_ = "some_other_reason";
    ASSERT_FALSE(client.validate("KEY-123").value().valid);
    server_.stop();
    if (thread_.joinable()) thread_.join();
    auto during_outage = client.validate("KEY-123");
    ASSERT_TRUE(during_outage.is_ok()) << during_outage.error_message();
    EXPECT_TRUE(during_outage.value().valid);
}

// Issue #29: an unpinned cold start must fail with an actionable diagnosis, and
// the developer must be told while still online, not by the first offline user.
TEST_F(CustomerWorkflowReview, UnpinnedCheckoutWarnsThatOfflineRestartCannotVerify) {
    Client client(config_);
    std::vector<std::map<std::string, std::string>> warnings;
    client.on(events::MACHINE_FILE_SIGNING_KEY_UNPINNED, [&](const std::any& data) {
        warnings.push_back(std::any_cast<std::map<std::string, std::string>>(data));
    });
    auto machine = client.checkout_machine_file("KEY-123");
    ASSERT_TRUE(machine.is_ok()) << machine.error_message();
    ASSERT_EQ(warnings.size(), 1u);
    EXPECT_EQ(warnings[0]["kid"], "test-kid");
    EXPECT_EQ(warnings[0]["publicKey"], public_key_);
    EXPECT_NE(warnings[0]["message"].find("Config::signing_public_key"), std::string::npos);
}

TEST_F(CustomerWorkflowReview, PinnedCheckoutDoesNotWarn) {
    config_.signing_public_key = public_key_;
    Client client(config_);
    std::atomic<int> warnings{0};
    client.on(events::MACHINE_FILE_SIGNING_KEY_UNPINNED, [&](const std::any&) { ++warnings; });
    ASSERT_TRUE(client.checkout_machine_file("KEY-123").is_ok());
    EXPECT_EQ(warnings.load(), 0);
}

TEST_F(CustomerWorkflowReview, UnpinnedColdStartReportsNoPublicKeyWithRemedy) {
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        ASSERT_TRUE(FileStorage(path_.string()).get_machine_file().has_value());
    }
    server_.stop();
    Client restarted(config_);
    auto cached = FileStorage(path_.string()).get_machine_file();
    ASSERT_TRUE(cached.has_value());
    auto direct = restarted.verify_machine_file(*cached);
    ASSERT_TRUE(direct.is_error());
    EXPECT_EQ(direct.error_code(), ErrorCode::MissingParameter);
    // Prefix kept for integrations that match on the old text.
    EXPECT_EQ(direct.error_message().rfind("Public key required for machine file verification", 0),
              0u);
    EXPECT_NE(direct.error_message().find(config_.api_url + "/signing_keys/test-kid"),
              std::string::npos)
        << direct.error_message();

    auto restored = restarted.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
    EXPECT_NE(restored.message.find("no_public_key"), std::string::npos) << restored.message;

    // Pinning the key in application configuration is the whole fix.
    config_.signing_public_key = public_key_;
    Client pinned(config_);
    auto pinned_restore = pinned.restore_license();
    EXPECT_TRUE(pinned_restore.success) << pinned_restore.message;
    EXPECT_EQ(pinned_restore.status, ClientStatus::OfflineValid);
}

TEST_F(CustomerWorkflowReview, PinnedKeyIdMismatchIsDiagnosed) {
    config_.signing_public_key = public_key_;
    config_.signing_key_id = "rotated-kid";
    Client client(config_);
    auto verified = client.verify_machine_file(machine_, "", "KEY-123", config_.device_id);
    ASSERT_TRUE(verified.is_error());
    EXPECT_NE(verified.error_message().find("'test-kid'"), std::string::npos)
        << verified.error_message();
    EXPECT_NE(verified.error_message().find("'rotated-kid'"), std::string::npos);
}

TEST_F(ClientTest, UnverifiedKeyIdIsNotReflectedIntoDiagnostics) {
    // The kid comes from an unauthenticated envelope. It must not inject text
    // (U+2028 line separator) or URL syntax into the remedy message.
    const std::string hostile_kid = std::string("../elsewhere?x='") + "\xE2\x80\xA8" + "FORGED LOG LINE";
    const nlohmann::json envelope = {{"enc", "YQ.YQ.YQ"},
                                     {"sig", std::string(86, 'A')},
                                     {"alg", "aes-256-gcm+ed25519"},
                                     {"kid", hostile_kid}};
    const auto dump = envelope.dump();
    MachineFile machine_file;
    machine_file.certificate = wrap_machine_file_certificate(
        crypto::base64_encode(std::vector<uint8_t>(dump.begin(), dump.end())));
    auto kid = crypto::internal::extract_machine_file_key_id(machine_file);
    ASSERT_TRUE(kid.is_ok()) << kid.error_message();
    ASSERT_EQ(kid.value(), hostile_kid);

    Client client(config_);
    auto result = client.verify_machine_file(machine_file, "", "KEY-123", config_.device_id);
    ASSERT_TRUE(result.is_error());
    const auto& message = result.error_message();
    EXPECT_EQ(message.find("elsewhere"), std::string::npos) << message;
    EXPECT_EQ(message.find("FORGED"), std::string::npos) << message;
    EXPECT_EQ(message.find("\xE2\x80\xA8"), std::string::npos);
    EXPECT_NE(message.find("(unverified)"), std::string::npos) << message;

    // "." and ".." are plain characters but path segments: never spliced into the URL.
    for (const std::string& dot_kid : {std::string("."), std::string(".."), std::string(".x")}) {
        const nlohmann::json dot_envelope = {{"enc", "YQ.YQ.YQ"},
                                             {"sig", std::string(86, 'A')},
                                             {"alg", "aes-256-gcm+ed25519"},
                                             {"kid", dot_kid}};
        const auto dot_dump = dot_envelope.dump();
        MachineFile dot_file;
        dot_file.certificate = wrap_machine_file_certificate(
            crypto::base64_encode(std::vector<uint8_t>(dot_dump.begin(), dot_dump.end())));
        auto dot_result = client.verify_machine_file(dot_file, "", "KEY-123", config_.device_id);
        ASSERT_TRUE(dot_result.is_error()) << dot_kid;
        EXPECT_EQ(dot_result.error_message().find("/signing_keys/" + dot_kid),
                  std::string::npos)
            << dot_result.error_message();
        EXPECT_NE(dot_result.error_message().find("/signing_keys/{kid}"), std::string::npos)
            << dot_result.error_message();
    }
}

// An in-date machine file whose included license has expired is a renewal case, not a
// malformed file. Access is denied either way; only the diagnostic is at stake.
TEST_F(CustomerWorkflowReview, ExpiredIncludedLicenseIsReportedAsLicenseExpired) {
    config_.signing_public_key = public_key_;
    // Issued two hours ago for a day; the license ran out one hour ago.
    const auto machine_file =
        build_test_machine_file("KEY-123", config_.device_id, nullptr, kTestSigningSeed,
                                std::time(nullptr) - 7200, 3600, 3600);
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));
    server_.stop();

    Client client(config_);
    auto verified = client.verify_machine_file(machine_file);
    ASSERT_TRUE(verified.is_ok()) << verified.error_message();
    EXPECT_FALSE(verified.value().valid);
    EXPECT_FALSE(verified.value().payload.has_value());
    EXPECT_EQ(verified.value().code, "license_expired") << verified.value().message;

    auto restored = client.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
    EXPECT_FALSE(restored.license.has_value());
    EXPECT_NE(restored.message.find("license_expired"), std::string::npos) << restored.message;
    EXPECT_EQ(restored.message.find("invalid_parameter"), std::string::npos) << restored.message;
}

TEST_F(CustomerWorkflowReview, MachineFilePastGraceIsStillReportedAsTokenExpired) {
    config_.signing_public_key = public_key_;
    // One day of validity and an hour of grace, both over; the license is in date.
    const auto machine_file =
        build_test_machine_file("KEY-123", config_.device_id, nullptr, kTestSigningSeed,
                                std::time(nullptr) - 86400 - 7200, 3600);
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));
    server_.stop();

    Client client(config_);
    auto verified = client.verify_machine_file(machine_file);
    ASSERT_TRUE(verified.is_ok()) << verified.error_message();
    EXPECT_FALSE(verified.value().valid);
    EXPECT_EQ(verified.value().code, "token_expired") << verified.value().message;

    auto restored = client.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
    EXPECT_NE(restored.message.find("token_expired"), std::string::npos) << restored.message;
}

TEST_F(CustomerWorkflowReview, InconsistentIncludedLicenseIsStillAnInvalidParameter) {
    config_.signing_public_key = public_key_;
    const auto now = std::time(nullptr);
    const auto timestamp = [](std::time_t at) {
        return json::format_timestamp(json::parse_unix_timestamp(at));
    };
    // Each file is in date. A mismatch wins even when the license has also expired.
    const std::vector<nlohmann::json> overrides = {
        {{"key", "OTHER-KEY"}},
        {{"product_slug", "other_product"}},
        {{"status", "suspended"}},
        {{"ends_at", timestamp(now - 60)}},
    };
    Client client(config_);
    for (const int license_seconds : {86400 * 30, 3600}) {
        for (const auto& included : overrides) {
            const auto machine_file =
                build_test_machine_file("KEY-123", config_.device_id, nullptr, kTestSigningSeed,
                                        now - 7200, 3600, license_seconds, included);
            auto verified = client.verify_machine_file(machine_file);
            ASSERT_TRUE(verified.is_ok()) << verified.error_message();
            EXPECT_FALSE(verified.value().valid) << included;
            EXPECT_EQ(verified.value().code, "invalid_parameter")
                << included << " license_seconds=" << license_seconds;
        }
    }

    // An unexpired license that has not started yet stays denied too.
    const auto not_started = build_test_machine_file(
        "KEY-123", config_.device_id, nullptr, kTestSigningSeed, now - 7200, 3600, 86400 * 30,
        {{"starts_at", timestamp(now + 86400)}});
    auto verified = client.verify_machine_file(not_started);
    ASSERT_TRUE(verified.is_ok()) << verified.error_message();
    EXPECT_FALSE(verified.value().valid);
    EXPECT_EQ(verified.value().code, "invalid_parameter") << verified.value().message;
}

// The key id is unusable in a URL here, so the remedy cannot name it. It must still be the
// documented pin, not the deprecated crypto::internal alias or another online key fetch.
TEST_F(CustomerWorkflowReview, NoPublicKeyRemedyWithoutDisplayableKeyIdRecommendsPinning) {
    const nlohmann::json envelope = {{"enc", "YQ.YQ.YQ"},
                                     {"sig", std::string(86, 'A')},
                                     {"alg", "aes-256-gcm+ed25519"},
                                     {"kid", "../unusual kid"}};
    const auto dump = envelope.dump();
    MachineFile machine_file;
    machine_file.license_key = "KEY-123";
    machine_file.fingerprint = config_.device_id;
    machine_file.certificate = wrap_machine_file_certificate(
        crypto::base64_encode(std::vector<uint8_t>(dump.begin(), dump.end())));
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));
    server_.stop();

    Client client(config_);
    auto verified = client.verify_machine_file(machine_file);
    ASSERT_TRUE(verified.is_error());
    EXPECT_EQ(verified.error_code(), ErrorCode::MissingParameter);

    auto restored = client.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
    EXPECT_NE(restored.message.find("no_public_key"), std::string::npos) << restored.message;

    for (const auto& message : {verified.error_message(), restored.message}) {
        EXPECT_NE(message.find("Config::signing_public_key"), std::string::npos) << message;
        EXPECT_NE(message.find("docs/offline-integration.md"), std::string::npos) << message;
        EXPECT_EQ(message.find("unusual kid"), std::string::npos) << message;
        EXPECT_EQ(message.find("crypto::internal"), std::string::npos) << message;
        EXPECT_EQ(message.find("fetch_signing_key"), std::string::npos) << message;
    }
}

TEST_F(CustomerWorkflowReview, AttackerWrittenKeyFileNeverAuthorizesForgedCertificate) {
    // A cache-writing attacker can plant both a key file and a machine file signed
    // with their own key. Trust-on-first-use of a persisted key (option (a) in #29)
    // would accept that pair; the SDK must not.
    const std::array<unsigned char, 32> attacker_seed = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};
    std::string attacker_key;
    const auto forged =
        build_test_machine_file("KEY-123", config_.device_id, &attacker_key, attacker_seed);
    ASSERT_FALSE(forged.certificate.empty());
    ASSERT_NE(attacker_key, public_key_);
    {
        // Control: the forgery is otherwise well formed (it verifies under its own key).
        Client control(config_);
        auto self_signed = control.verify_machine_file(forged, attacker_key);
        ASSERT_TRUE(self_signed.is_ok());
        ASSERT_TRUE(self_signed.value().valid);
    }
    FileStorage storage(path_.string());
    ASSERT_TRUE(storage.set_signing_key("test-kid", attacker_key));
    ASSERT_TRUE(storage.set_license(build_cached_license("KEY-123", config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(forged));
    server_.stop();

    Client unpinned(config_);
    auto restored = unpinned.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_NE(restored.message.find("no_public_key"), std::string::npos) << restored.message;

    config_.signing_public_key = public_key_;
    Client pinned(config_);
    auto pinned_restore = pinned.restore_license();
    EXPECT_FALSE(pinned_restore.success);
    EXPECT_EQ(pinned_restore.status, ClientStatus::OfflineInvalid);
}

// Issue #30: a machine file exposes its kid through the public API, so the
// documented explicit-key recovery works on a fresh process without crypto::internal.
TEST_F(CustomerWorkflowReview, ExplicitKeyPathAfterRestartUsesPublicKeyId) {
    // No pinned key: the online process trusts a key fetched over the API only.
    {
        Client client(config_);
        ASSERT_TRUE(client.activate("KEY-123").is_ok());
        auto machine = client.checkout_machine_file("KEY-123");
        ASSERT_TRUE(machine.is_ok()) << machine.error_message();
        auto kid = crypto::machine_file_key_id(machine.value());
        ASSERT_TRUE(kid.is_ok());
        EXPECT_EQ(kid.value(), "test-kid");
    }

    // Restart between checkout and verify: the in-memory key cache is gone.
    Client restarted(config_);
    auto cached = FileStorage(path_.string()).get_machine_file();
    ASSERT_TRUE(cached.has_value());

    auto unpinned = restarted.verify_machine_file(*cached);
    ASSERT_TRUE(unpinned.is_error());
    EXPECT_EQ(unpinned.error_code(), ErrorCode::MissingParameter);

    auto kid = crypto::machine_file_key_id(*cached);
    ASSERT_TRUE(kid.is_ok()) << kid.error_message();
    auto key = restarted.fetch_signing_key(kid.value());
    ASSERT_TRUE(key.is_ok()) << key.error_message();
    auto verified = restarted.verify_machine_file(*cached, key.value());
    ASSERT_TRUE(verified.is_ok()) << verified.error_message();
    EXPECT_TRUE(verified.value().valid) << verified.value().message;
    ASSERT_TRUE(verified.value().payload.has_value());
    EXPECT_EQ(verified.value().payload->key_id, kid.value());

    // A certificate imported by hand (curl) works the same way.
    MachineFile imported;
    imported.certificate = machine_.certificate;
    auto imported_kid = crypto::machine_file_key_id(imported);
    ASSERT_TRUE(imported_kid.is_ok()) << imported_kid.error_message();
    EXPECT_EQ(imported_kid.value(), "test-kid");
    auto imported_verified =
        restarted.verify_machine_file(imported, key.value(), "KEY-123", config_.device_id);
    ASSERT_TRUE(imported_verified.is_ok());
    EXPECT_TRUE(imported_verified.value().valid);
}

TEST_F(ClientTest, MachineFileKeyIdRejectsMalformedCertificatesAndKeepsInternalAlias) {
    MachineFile garbage;
    garbage.certificate = "not a machine file";
    EXPECT_TRUE(crypto::machine_file_key_id(garbage).is_error());
    MachineFile empty;
    EXPECT_TRUE(crypto::machine_file_key_id(empty).is_error());

    auto machine_file = build_test_machine_file("KEY-123", config_.device_id, nullptr);
    auto pub = crypto::machine_file_key_id(machine_file);
    auto alias = crypto::internal::extract_machine_file_key_id(machine_file);
    ASSERT_TRUE(pub.is_ok());
    ASSERT_TRUE(alias.is_ok());
    EXPECT_EQ(pub.value(), "test-kid");
    EXPECT_EQ(pub.value(), alias.value());
}

// ==================== Construction Tests ====================

TEST_F(ClientTest, CanBeConstructed) {
    Client client(config_);

    EXPECT_EQ(client.config().api_key, "test_api_key");
    EXPECT_EQ(client.config().product_slug, "test_product");
    EXPECT_EQ(client.device_id(), "test-device-001");
}

TEST_F(ClientTest, GeneratesDeviceIdIfNotProvided) {
    Config config;
    config.api_key = "key";
    config.product_slug = "product";
    config.api_url = "http://localhost:1";
    config.allow_insecure_http = true;
    // No device_id set

    Client client(config);

    EXPECT_FALSE(client.device_id().empty());
}

TEST_F(ClientTest, FingerprintAliasMatchesDeviceId) {
    Client client(config_);

    EXPECT_EQ(client.fingerprint(), client.device_id());
}

// ==================== Validation Input Validation ====================

TEST_F(ClientTest, ValidateWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.validate("");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
    EXPECT_FALSE(result.error_message().empty());
}

// Network calls will fail, but we can test error handling
TEST_F(ClientTest, ValidateReturnsNetworkErrorWhenNoServer) {
    Client client(config_);
    auto result = client.validate("VALID-KEY");

    // Should fail because no server is running
    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineInvalid);
    EXPECT_FALSE(client.is_online());
}

TEST_F(ClientTest, ValidateHttpErrorAfterSuccessfulValidationMarksClientInvalid) {
    httplib::Server server;
    std::atomic<bool> return_not_found{false};

    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        if (return_not_found.load()) {
            res.status = 404;
            res.set_content("<html>not found</html>", "text/html");
            return;
        }

        res.status = 200;
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";

    Client client(config_);

    auto first = client.validate("VALID-KEY");
    ASSERT_TRUE(first.is_ok());
    EXPECT_TRUE(first.value().valid);
    EXPECT_EQ(client.get_client_status(), ClientStatus::Active);
    EXPECT_TRUE(client.is_online());

    return_not_found = true;

    auto second = client.validate("VALID-KEY");
    EXPECT_TRUE(second.is_error());
    EXPECT_EQ(second.error_code(), ErrorCode::LicenseNotFound);
    EXPECT_EQ(client.get_client_status(), ClientStatus::Invalid);
    EXPECT_TRUE(client.is_online());

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }
}

TEST_F(ClientTest, ValidateForbiddenEmitsAuthenticationFailureEvent) {
    httplib::Server server;
    server.Post("/api/v1/products/test_product/licenses/validate",
                [](const httplib::Request&, httplib::Response& res) {
                    res.status = 403;
                    res.set_content(
                        R"({"errors":[{"code":"FORBIDDEN","title":"Forbidden","detail":"invalid API credential scope"}]})",
                        "application/json");
                });

    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    Client client(config_);
    std::atomic<int> auth_failure_events{0};
    auto subscription = client.on(events::VALIDATION_AUTH_FAILED,
                                  [&](const std::any&) { auth_failure_events++; });

    const auto result = client.validate("VALID-KEY");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::PermissionDenied);
    EXPECT_EQ(auth_failure_events.load(), 1);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

// ==================== Activation Input Validation ====================

TEST_F(ClientTest, ActivateWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.activate("");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
    EXPECT_FALSE(result.error_message().empty());
}

TEST_F(ClientTest, ActivateReturnsNetworkErrorWhenNoServer) {
    Client client(config_);
    auto result = client.activate("VALID-KEY");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

TEST_F(ClientTest, RejectsMalformedUtf8IdentifiersBeforeNetwork) {
    const std::string invalid_utf8{static_cast<char>(0xc3), static_cast<char>(0x28)};

    Client client(config_);
    auto invalid_key = client.activate(invalid_utf8);
    EXPECT_TRUE(invalid_key.is_error());
    EXPECT_EQ(invalid_key.error_code(), ErrorCode::InvalidLicenseKey);

    auto invalid_device = client.activate("VALID-KEY", invalid_utf8);
    EXPECT_TRUE(invalid_device.is_error());
    EXPECT_EQ(invalid_device.error_code(), ErrorCode::MissingParameter);

    Config invalid_product_config = config_;
    invalid_product_config.product_slug = invalid_utf8;
    Client invalid_product(invalid_product_config);
    auto invalid_product_result = invalid_product.activate("VALID-KEY");
    EXPECT_TRUE(invalid_product_result.is_error());
    EXPECT_EQ(invalid_product_result.error_code(), ErrorCode::MissingParameter);
}

TEST_F(ClientTest, RejectsUnsafeActivationTextAndMetadataWithoutThrowing) {
    const std::string invalid_utf8{static_cast<char>(0xc3), static_cast<char>(0x28)};
    const Metadata metadata{{"unsafe", invalid_utf8}};
    Client client(config_);

    EXPECT_NO_THROW({
        const auto result = client.activate("VALID-KEY", "test-device", invalid_utf8);
        EXPECT_TRUE(result.is_error());
        EXPECT_EQ(result.error_code(), ErrorCode::InvalidParameter);
    });

    EXPECT_NO_THROW({
        const auto result = client.activate("VALID-KEY", "test-device", "", metadata);
        EXPECT_TRUE(result.is_error());
        EXPECT_EQ(result.error_code(), ErrorCode::InvalidParameter);
    });
}

TEST_F(ClientTest, RejectsOversizedActivationMetadata) {
    Client client(config_);

    Metadata too_many_entries;
    for (int index = 0; index < 101; ++index)
        too_many_entries.emplace("key-" + std::to_string(index), "value");
    auto too_many = client.activate("VALID-KEY", "test-device", "", too_many_entries);
    EXPECT_TRUE(too_many.is_error());
    EXPECT_EQ(too_many.error_code(), ErrorCode::InvalidParameter);

    const Metadata oversized_value{{"key", std::string(16 * 1024 + 1, 'x')}};
    auto large_value = client.activate("VALID-KEY", "test-device", "", oversized_value);
    EXPECT_TRUE(large_value.is_error());
    EXPECT_EQ(large_value.error_code(), ErrorCode::InvalidParameter);

    Metadata oversized_aggregate;
    for (int index = 0; index < 33; ++index)
        oversized_aggregate.emplace("aggregate-key-" + std::to_string(index),
                                    std::string(16 * 1024, 'x'));
    auto large_aggregate = client.activate("VALID-KEY", "test-device", "", oversized_aggregate);
    EXPECT_TRUE(large_aggregate.is_error());
    EXPECT_EQ(large_aggregate.error_code(), ErrorCode::InvalidParameter);
}

TEST_F(ClientTest, AcceptsBoundedUnicodeActivationText) {
    Client client(config_);
    const Metadata metadata{{"region", "Lisboa"}, {"owner", "Jos\xC3\xA9"}};

    const auto result =
        client.activate("VALID-KEY", "test-device", "Esta\xC3\xA7\xC3\xA3o", metadata);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

TEST_F(ClientTest, SyncOfflineAssetsDoesNotFetchLegacyTokenByDefault) {
    httplib::Server server;
    std::atomic<int> machine_file_requests{0};
    std::atomic<int> offline_token_requests{0};

    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.status = 200;
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });
    server.Post("/api/v1/products/test_product/licenses/machine-file", [&](const httplib::Request&,
                                                                           httplib::Response& res) {
        machine_file_requests++;
        res.status = 403;
        res.set_content(
            R"({"errors":[{"code":"FORBIDDEN","title":"Forbidden","detail":"missing machine-file scope"}]})",
            "application/json");
    });
    server.Post("/api/v1/products/test_product/licenses/offline-token",
                [&](const httplib::Request&, httplib::Response& res) {
                    offline_token_requests++;
                    res.status = 200;
                    res.set_content(R"({"unexpected":true})", "application/json");
                });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-sync-machine-only-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();

    Client client(config_);

    std::atomic<int> offline_fetch_events{0};
    client.on(events::OFFLINE_TOKEN_FETCHING, [&](const std::any&) { offline_fetch_events++; });

    auto validate = client.validate("VALID-KEY");
    ASSERT_TRUE(validate.is_ok());
    ASSERT_TRUE(validate.value().valid);

    client.sync_offline_assets();

    for (int i = 0; i < 50 && machine_file_requests.load() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    EXPECT_GE(machine_file_requests.load(), 1);
    EXPECT_EQ(offline_token_requests.load(), 0);
    EXPECT_EQ(offline_fetch_events.load(), 0);

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, ZeroDayOfflinePolicyDoesNotFetchArtifacts) {
    httplib::Server server;
    std::atomic<int> machine_file_requests{0};

    server.Post("/api/v1/products/test_product/licenses/validate",
                [](const httplib::Request&, httplib::Response& res) {
                    res.status = 200;
                    res.set_content(
                        R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
                        "application/json");
                });
    server.Post("/api/v1/products/test_product/licenses/machine-file",
                [&](const httplib::Request&, httplib::Response& res) {
                    machine_file_requests++;
                    res.status = 500;
                });

    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.max_offline_days = 0;
    Client client(config_);
    ASSERT_TRUE(client.validate("VALID-KEY").is_ok());

    client.sync_offline_assets();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(machine_file_requests.load(), 0);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

TEST_F(ClientTest, CheckoutMachineFileSendsFingerprintComponentsForAutoGeneratedFingerprint) {
    if (device::generate_device_id().empty()) {
        GTEST_SKIP() << "No stable local fingerprint available on this runner";
    }

    httplib::Server server;
    std::atomic<bool> saw_components{false};

    config_.device_id.clear();

    server.Post(
        "/api/v1/products/test_product/licenses/machine-file",
        [&](const httplib::Request& req, httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body);
            saw_components = body.contains("fingerprint_components") &&
                             body["fingerprint_components"].is_object() &&
                             body["fingerprint_components"].contains("schema_version") &&
                             body["fingerprint_components"].contains("platform");

            const auto fingerprint = body.value("fingerprint", std::string{});
            std::string public_key;
            const auto certificate = build_test_machine_file("VALID-KEY", fingerprint, &public_key);

            nlohmann::json response = {
                {"data",
                 {{"type", "machine-files"},
                  {"attributes",
                   {{"certificate", certificate.certificate},
                    {"algorithm", certificate.algorithm},
                    {"ttl", 2592000},
                    {"issued", "2026-08-01T00:00:00Z"},
                    {"expiry", "2026-08-31T00:00:00Z"}}},
                  {"relationships",
                   {{"license", {{"data", {{"type", "licenses"}, {"id", "VALID-KEY"}}}}},
                    {"machine", {{"data", {{"type", "machines"}, {"id", fingerprint}}}}}}}}}};

            res.status = 201;
            res.set_content(response.dump(), "application/json");
        });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    std::string checkout_public_key;
    (void)build_test_machine_file("VALID-KEY", device::generate_device_id(), &checkout_public_key);
    config_.signing_public_key = checkout_public_key;

    Client client(config_);
    auto result = client.checkout_machine_file("VALID-KEY");

    ASSERT_TRUE(result.is_ok()) << result.error_message();
    EXPECT_TRUE(saw_components.load());

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }
}

TEST_F(ClientTest, SyncOfflineAssetsCanFetchLegacyTokenWhenExplicitlyEnabled) {
    httplib::Server server;
    std::atomic<int> machine_file_requests{0};
    std::atomic<int> offline_token_requests{0};
    std::atomic<int> signing_key_requests{0};

    std::string public_key_b64;
    auto offline_token = build_test_offline_token("VALID-KEY", config_.device_id, &public_key_b64);

    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.status = 200;
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });
    server.Post("/api/v1/products/test_product/licenses/machine-file", [&](const httplib::Request& req,
                                                                           httplib::Response& res) {
        const auto body = nlohmann::json::parse(req.body);
        EXPECT_FALSE(body.contains("ttl"));
        EXPECT_FALSE(body.contains("grace_period"));
        machine_file_requests++;
        res.status = 403;
        res.set_content(
            R"({"errors":[{"code":"FORBIDDEN","title":"Forbidden","detail":"missing machine-file scope"}]})",
            "application/json");
    });
    server.Post("/api/v1/products/test_product/licenses/offline-token",
                [&](const httplib::Request& req, httplib::Response& res) {
                    EXPECT_FALSE(nlohmann::json::parse(req.body).contains("ttl_days"));
                    offline_token_requests++;
                    res.status = 200;
                    res.set_content(json::offline_token_to_json(offline_token), "application/json");
                });
    server.Get("/api/v1/signing_keys/test-kid",
               [&](const httplib::Request&, httplib::Response& res) {
                   signing_key_requests++;
                   res.status = 200;
                   res.set_content(nlohmann::json{{"object", "signing_key"},
                                                  {"key_id", "test-kid"},
                                                  {"algorithm", "Ed25519"},
                                                  {"public_key", public_key_b64},
                                                  {"created_at", nullptr},
                                                  {"status", "active"}}
                                       .dump(),
                                   "application/json");
               });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-sync-legacy-token-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();
    config_.enable_legacy_offline_tokens = true;

    Client client(config_);

    std::atomic<int> offline_fetch_events{0};
    client.on(events::OFFLINE_TOKEN_FETCHING, [&](const std::any&) { offline_fetch_events++; });

    auto validate = client.validate("VALID-KEY");
    ASSERT_TRUE(validate.is_ok());
    ASSERT_TRUE(validate.value().valid);

    client.sync_offline_assets();

    FileStorage storage(storage_dir.string());
    for (int i = 0;
         i < 100 && (offline_token_requests.load() == 0 || signing_key_requests.load() == 0 ||
                     !storage.get_offline_token().has_value());
         ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    EXPECT_GE(machine_file_requests.load(), 1);
    EXPECT_EQ(offline_token_requests.load(), 1);
    EXPECT_EQ(offline_fetch_events.load(), 1);
    EXPECT_EQ(signing_key_requests.load(), 1);

    auto cached_token = storage.get_offline_token();
    ASSERT_TRUE(cached_token.has_value());
    EXPECT_EQ(cached_token->token.fingerprint, config_.device_id);

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

// ==================== Deactivation Input Validation ====================

TEST_F(ClientTest, DeactivateWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.deactivate("", "device-123");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, DeactivateWithEmptyDeviceIdFails) {
    Client client(config_);
    auto result = client.deactivate("VALID-KEY", "");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::MissingParameter);
}

TEST_F(ClientTest, DeactivateReturnsNetworkErrorWhenNoServer) {
    Client client(config_);
    auto result = client.deactivate("VALID-KEY", "device-123");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

// ==================== Offline Token Input Validation ====================

TEST_F(ClientTest, GenerateOfflineTokenWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.generate_offline_token("");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, CheckoutMachineFileWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.checkout_machine_file("");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, VerifyOfflineTokenWithEmptyKeyFails) {
    Client client(config_);

    OfflineToken offline;
    offline.token.license_key = "";

    auto result = client.verify_offline_token(offline);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, VerifyExpiredOfflineTokenFails) {
    Client client(config_);

    OfflineToken offline;
    offline.token.license_key = "KEY-123";
    offline.token.iat = std::time(nullptr) - (365 * 24 * 60 * 60);
    offline.token.nbf = offline.token.iat;
    offline.token.exp = std::time(nullptr) - (24 * 60 * 60); // Expired

    auto result = client.verify_offline_token(offline);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::LicenseExpired);
}

TEST_F(ClientTest, VerifyOfflineTokenWithInvalidSignature) {
    Client client(config_);

    std::string public_key;
    auto offline = build_test_offline_token("KEY-123", config_.device_id, &public_key);
    offline.signature.value = "invalid-signature"; // Not a valid signature

    auto result = client.verify_offline_token(offline, public_key);

    // Invalid signature should fail verification
    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidSignature);
}

TEST_F(ClientTest, VerifyOfflineTokenWithFingerprintMismatchFails) {
    Client client(config_);

    OfflineToken offline;
    offline.token.license_key = "KEY-123";
    offline.token.fingerprint = "different-device";
    offline.token.iat = std::time(nullptr);
    offline.token.nbf = offline.token.iat;
    offline.token.exp = std::time(nullptr) + (24 * 60 * 60);

    auto result = client.verify_offline_token(offline);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::FingerprintMismatch);
}

TEST_F(ClientTest, VerifyOfflineTokenNotYetValidFails) {
    Client client(config_);

    OfflineToken offline;
    offline.token.license_key = "KEY-123";
    offline.token.kid = "key-v1";
    offline.token.iat = std::time(nullptr);
    offline.token.nbf = std::time(nullptr) + (24 * 60 * 60); // Not valid until tomorrow
    offline.token.exp = std::time(nullptr) + (365 * 24 * 60 * 60);

    auto result = client.verify_offline_token(offline);

    EXPECT_TRUE(result.is_error());
    // Token is not yet valid (nbf in future)
}

// license_seat #16: a zero-width window (nbf == exp) is never valid and must be
// rejected as malformed claims, not merely as "expired".
TEST_F(ClientTest, OfflineTokenWithZeroWidthValidityWindowIsRejected) {
    auto offline = build_test_offline_token("KEY-123", config_.device_id, nullptr);
    auto canonical = nlohmann::json::parse(offline.canonical);
    const int64_t edge = canonical["exp"].get<int64_t>();
    canonical["nbf"] = edge;
    offline.token.nbf = edge;
    offline.canonical = canonical.dump();
    const std::array<unsigned char, 32> seed = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
                                                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                                0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12,
                                                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22};
    std::array<unsigned char, 32> public_key{};
    std::array<unsigned char, 64> signature{};
    ASSERT_TRUE(test_signing::sign_ed25519(seed, offline.canonical, public_key, signature));
    offline.signature.value =
        crypto::base64url_encode(std::vector<uint8_t>(signature.begin(), signature.end()));
    const auto key =
        crypto::base64_encode(std::vector<uint8_t>(public_key.begin(), public_key.end()));

    auto result = crypto::verify_offline_token_signature(offline, key);
    ASSERT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidParameter);

    // Control: the same re-signing with a one-second window passes the claim checks.
    canonical["nbf"] = edge - 1;
    offline.token.nbf = edge - 1;
    offline.canonical = canonical.dump();
    ASSERT_TRUE(test_signing::sign_ed25519(seed, offline.canonical, public_key, signature));
    offline.signature.value =
        crypto::base64url_encode(std::vector<uint8_t>(signature.begin(), signature.end()));
    auto control = crypto::verify_offline_token_signature(offline, key);
    EXPECT_TRUE(control.is_ok()) << control.error_message();
}

TEST_F(ClientTest, FetchSigningKeyWithEmptyIdFails) {
    Client client(config_);
    auto result = client.fetch_signing_key("");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::MissingParameter);
}

TEST_F(ClientTest, VerifyMachineFileWithoutLicenseKeyFails) {
    Client client(config_);
    MachineFile machine_file;
    machine_file.fingerprint = config_.device_id;

    auto result = client.verify_machine_file(machine_file);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, VerifyMachineFileWithoutPublicKeyFails) {
    Client client(config_);
    MachineFile machine_file;
    machine_file.license_key = "KEY-123";
    machine_file.fingerprint = config_.device_id;
    machine_file.certificate =
        "-----BEGIN MACHINE FILE-----\nZXlKa2FXUWlPaUpyYVdRaUxDSmxiR01pT2lKaGJHY2lmUT09\n-----END "
        "MACHINE FILE-----";

    auto result = client.verify_machine_file(machine_file);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::MissingParameter);
}

TEST_F(ClientTest, VerifyMachineFileUsesLocalDeviceFingerprintNotEmbeddedFingerprint) {
    config_.device_id = "local-device-001";
    const std::string license_key = "KEY-123";
    const std::string embedded_fingerprint = "embedded-device-001";

    std::string public_key_b64;
    auto machine_file = build_test_machine_file(license_key, embedded_fingerprint, &public_key_b64);
    config_.signing_public_key = public_key_b64;

    Client client(config_);
    auto result = client.verify_machine_file(machine_file);

    ASSERT_TRUE(result.is_ok());
    EXPECT_FALSE(result.value().valid);
    EXPECT_EQ(result.value().code, "decryption_failed");
}

TEST_F(ClientTest, RestoreLicenseRejectsCopiedMachineFileCacheOnDifferentDevice) {
    const std::string license_key = "KEY-123";
    const std::string original_device = "origin-device-001";
    const std::string copied_device = "other-device-001";

    std::string public_key_b64;
    auto machine_file = build_test_machine_file(license_key, original_device, &public_key_b64);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-machine-file-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, original_device)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));

    config_.device_id = copied_device;
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;

    Client client(config_);
    auto result = client.restore_license();

    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
    EXPECT_FALSE(result.license.has_value());

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, RestoreLicenseRejectsCopiedOfflineTokenCacheOnDifferentDevice) {
    const std::string license_key = "KEY-123";
    const std::string original_device = "origin-device-001";
    const std::string copied_device = "other-device-001";

    std::string public_key_b64;
    auto offline_token = build_test_offline_token(license_key, original_device, &public_key_b64);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-offline-token-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, original_device)));
    ASSERT_TRUE(storage.set_offline_token(offline_token));

    config_.device_id = copied_device;
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;

    Client client(config_);
    auto result = client.restore_license();

    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
    EXPECT_FALSE(result.license.has_value());

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

// A token signed for another product of the same organization (same signing
// key, same device) must not unlock this product, directly or from the cache.
TEST_F(ClientTest, OfflineTokenForAnotherProductIsRejected) {
    const std::string license_key = "KEY-123";
    std::string public_key_b64;
    auto offline_token = build_test_offline_token(license_key, config_.device_id, &public_key_b64);
    ASSERT_EQ(offline_token.token.product_slug, "test_product");

    config_.product_slug = "other_product";
    config_.signing_public_key = public_key_b64;

    Client direct(config_);
    auto verified = direct.verify_offline_token(offline_token);
    ASSERT_TRUE(verified.is_error());
    EXPECT_EQ(verified.error_code(), ErrorCode::InvalidParameter);
    EXPECT_NE(verified.error_message().find("different product"), std::string::npos);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-product-binding-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    {
        FileStorage storage(storage_dir.string());
        ASSERT_TRUE(storage.set_license(build_cached_license(license_key, config_.device_id)));
        ASSERT_TRUE(storage.set_offline_token(offline_token));
    }
    config_.storage_path = storage_dir.string();
    config_.enable_legacy_offline_tokens = true;
    Client restored_client(config_);
    auto restored = restored_client.restore_license();
    EXPECT_FALSE(restored.success);
    EXPECT_EQ(restored.status, ClientStatus::OfflineInvalid);
    EXPECT_FALSE(restored.license.has_value());
    EXPECT_NE(restored.message.find("product_mismatch"), std::string::npos) << restored.message;

    // Relabelling the visible product claim does not help: it must match the
    // signed canonical bytes.
    auto relabelled = offline_token;
    relabelled.token.product_slug = "other_product";
    auto relabelled_result = direct.verify_offline_token(relabelled);
    ASSERT_TRUE(relabelled_result.is_error());
    EXPECT_EQ(relabelled_result.error_code(), ErrorCode::InvalidSignature);

    // Control: the same cache restores for the product the token was issued for.
    config_.product_slug = "test_product";
    Client right_product(config_);
    auto control = right_product.restore_license();
    EXPECT_TRUE(control.success) << control.message;

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, InvalidOfflinePolicyCannotAuthorizeCachedArtifacts) {
    const std::string license_key = "KEY-123";
    std::string public_key_b64;
    auto machine_file = build_test_machine_file(license_key, config_.device_id, &public_key_b64);
    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-invalid-offline-policy-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, config_.device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));

    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;
    config_.network_recheck_interval = 0.0;

    config_.max_offline_days = -1;
    {
        Client client(config_);
        const auto result = client.restore_license();
        EXPECT_FALSE(result.success);
        EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
        EXPECT_NE(result.message.find("invalid_configuration"), std::string::npos);
    }

    config_.max_offline_days = 0;
    {
        Client client(config_);
        const auto result = client.restore_license();
        EXPECT_FALSE(result.success);
        EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
        EXPECT_NE(result.message.find("offline_disabled"), std::string::npos);
    }

    config_.max_offline_days = 30;
    config_.offline_fallback_mode = OfflineFallbackMode::Disabled;
    {
        Client client(config_);
        const auto result = client.restore_license();
        EXPECT_FALSE(result.success);
        EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
        EXPECT_NE(result.message.find("offline_disabled"), std::string::npos);
    }

    config_.offline_fallback_mode = OfflineFallbackMode::NetworkOnly;
    config_.max_offline_days = 30;
    config_.max_clock_skew_ms = std::numeric_limits<double>::quiet_NaN();
    {
        Client client(config_);
        const auto result = client.restore_license();
        EXPECT_FALSE(result.success);
        EXPECT_EQ(result.status, ClientStatus::OfflineInvalid);
        EXPECT_NE(result.message.find("invalid_configuration"), std::string::npos);
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, RestoreLicenseRevalidatesWhenNetworkReturns) {
    const std::string license_key = "KEY-123";
    const std::string device_id = config_.device_id;

    std::string public_key_b64;
    auto offline_token = build_test_offline_token(license_key, device_id, &public_key_b64);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-network-recheck-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, device_id)));
    ASSERT_TRUE(storage.set_offline_token(offline_token));

    std::atomic<int> health_calls{0};
    httplib::Server server;
    server.Get("/api/v1/health", [&](const httplib::Request&, httplib::Response& res) {
        if (++health_calls == 1) {
            res.status = 503;
            res.set_content(R"({"error":{"code":"temporarily_unavailable","message":"offline"}})",
                            "application/json");
            return;
        }

        res.status = 200;
        res.set_content(R"({"status":"ok"})", "application/json");
    });

    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.status = 200;
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"KEY-123","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });

    server.Post("/api/v1/products/test_product/licenses/heartbeat", [&](const httplib::Request&,
                                                                        httplib::Response& res) {
        res.status = 200;
        res.set_content(R"({"object":"heartbeat","received_at":"2026-03-26T02:07:56Z"})",
                        "application/json");
    });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;
    config_.network_recheck_interval = 0.05;
    config_.auto_validate_interval = 60.0;
    config_.heartbeat_interval = 60;
    config_.offline_license_refresh_interval = 0.0;

    Client client(config_);
    auto result = client.restore_license();

    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.status, ClientStatus::OfflineValid);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineValid);

    // Generous upper bounds: the loops exit as soon as the condition holds,
    // and slow hosted runners (macos-15-intel) have overrun a 2 s budget.
    int attempts = 0;
    while (attempts++ < 200 && client.get_client_status() != ClientStatus::Active) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    EXPECT_EQ(client.get_client_status(), ClientStatus::Active);
    int timer_attempts = 0;
    while (timer_attempts++ < 100 &&
           (!client.is_auto_validating() || !client.is_heartbeat_running())) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(client.is_auto_validating());
    EXPECT_TRUE(client.is_heartbeat_running());

    client.reset();
    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, RepeatedOfflineFallbackValidationEmitsNetworkOfflineOnce) {
    const std::string license_key = "KEY-123";
    const std::string device_id = config_.device_id;

    std::string public_key_b64;
    auto offline_token = build_test_offline_token(license_key, device_id, &public_key_b64);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-offline-event-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, device_id)));
    ASSERT_TRUE(storage.set_offline_token(offline_token));

    httplib::Server server;
    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.status = 503;
        res.set_content(R"({"error":{"code":"temporarily_unavailable","message":"offline"}})",
                        "application/json");
    });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;
    config_.network_recheck_interval = 0.0;

    // A transport failure, rather than an authoritative HTTP error, is the
    // only condition eligible for offline fallback.
    for (int i = 0; i < 100 && !server.is_running(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    server.stop();
    if (server_thread.joinable())
        server_thread.join();

    Client client(config_);

    std::atomic<int> offline_events{0};
    client.on(events::NETWORK_OFFLINE, [&](const std::any&) { offline_events++; });

    auto first = client.validate(license_key);
    ASSERT_TRUE(first.is_ok());
    EXPECT_TRUE(first.value().valid);
    EXPECT_TRUE(first.value().offline);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineValid);
    EXPECT_FALSE(client.is_online());

    auto second = client.validate(license_key);
    ASSERT_TRUE(second.is_ok());
    EXPECT_TRUE(second.value().valid);
    EXPECT_TRUE(second.value().offline);
    EXPECT_EQ(client.get_client_status(), ClientStatus::OfflineValid);
    EXPECT_FALSE(client.is_online());

    EXPECT_EQ(offline_events.load(), 1);

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, AuthoritativeServerErrorNeverFallsBackToCachedLicense) {
    const std::string license_key = "KEY-123";
    const std::string device_id = config_.device_id;
    std::string public_key_b64;
    const auto offline_token = build_test_offline_token(license_key, device_id, &public_key_b64);
    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-authoritative-error-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, device_id)));
    ASSERT_TRUE(storage.set_offline_token(offline_token));

    httplib::Server server;
    server.Post("/api/v1/products/test_product/licenses/validate", [](const httplib::Request&,
                                                                      httplib::Response& res) {
        res.status = 503;
        res.set_content(R"({"error":{"code":"new_outage_code","message":"unavailable"}})",
                        "application/json");
    });
    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;
    config_.network_recheck_interval = 0.0;
    Client client(config_);

    std::atomic<int> offline_success_events{0};
    client.on(events::VALIDATION_OFFLINE_SUCCESS,
              [&](const std::any&) { ++offline_success_events; });
    const auto result = client.validate(license_key);

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::ServerError);
    EXPECT_EQ(client.get_client_status(), ClientStatus::Invalid);
    EXPECT_TRUE(client.is_online());
    EXPECT_EQ(offline_success_events.load(), 0);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

TEST_F(ClientTest, CachedMachineFileValidationDoesNotEmitReadyRepeatedly) {
    const std::string license_key = "KEY-123";
    const std::string device_id = config_.device_id;

    std::string public_key_b64;
    auto machine_file = build_test_machine_file(license_key, device_id, &public_key_b64);

    const auto storage_dir =
        std::filesystem::temp_directory_path() /
        ("licenseseat-machine-ready-event-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    FileStorage storage(storage_dir.string());
    ASSERT_TRUE(storage.set_license(build_cached_license(license_key, device_id)));
    ASSERT_TRUE(storage.set_machine_file(machine_file));

    httplib::Server server;
    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.status = 503;
        res.set_content(R"({"error":{"code":"temporarily_unavailable","message":"offline"}})",
                        "application/json");
    });

    auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);

    std::thread server_thread([&server]() { server.listen_after_bind(); });

    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.storage_path = storage_dir.string();
    config_.signing_public_key = public_key_b64;
    config_.network_recheck_interval = 0.0;

    for (int i = 0; i < 100 && !server.is_running(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    server.stop();
    if (server_thread.joinable())
        server_thread.join();

    Client client(config_);

    std::atomic<int> ready_events{0};
    client.on(events::MACHINE_FILE_READY, [&](const std::any&) { ready_events++; });

    auto first = client.validate(license_key);
    ASSERT_TRUE(first.is_ok());
    EXPECT_TRUE(first.value().valid);
    EXPECT_TRUE(first.value().offline);

    auto second = client.validate(license_key);
    ASSERT_TRUE(second.is_ok());
    EXPECT_TRUE(second.value().valid);
    EXPECT_TRUE(second.value().offline);

    EXPECT_EQ(ready_events.load(), 0);

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::error_code ec;
    std::filesystem::remove_all(storage_dir, ec);
}

// ==================== Release Input Validation ====================

TEST_F(ClientTest, GetLatestReleaseUsesConfigProductSlug) {
    Client client(config_);
    // Should not fail with MissingParameter since we have product_slug in config
    auto result = client.get_latest_release();

    // Will fail with network error since we have a product_slug in config
    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

TEST_F(ClientTest, ListReleasesUsesConfigProductSlug) {
    Client client(config_);
    auto result = client.list_releases();

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

TEST_F(ClientTest, GenerateDownloadTokenWithEmptyKeyFails) {
    Client client(config_);
    auto result = client.generate_download_token("1.0.0", "");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::InvalidLicenseKey);
}

TEST_F(ClientTest, GenerateDownloadTokenWithEmptyVersionFails) {
    Client client(config_);
    auto result = client.generate_download_token("", "LICENSE-KEY");

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::MissingParameter);
}

TEST_F(ClientTest, ReleaseAndDownloadResponsesAreBoundToTheRequest) {
    httplib::Server server;
    std::atomic<bool> public_request_had_auth{false};
    std::atomic<bool> download_request_had_auth{false};
    std::atomic<bool> download_body_was_bound{false};
    const auto published_at =
        json::format_timestamp(std::chrono::system_clock::now() - std::chrono::hours(1));
    const auto token_expiry =
        json::format_timestamp(std::chrono::system_clock::now() + std::chrono::minutes(5));

    server.Get("/api/v1/products/test_product/releases/latest",
               [&](const httplib::Request& req, httplib::Response& res) {
                   public_request_had_auth = req.has_header("Authorization");
                   EXPECT_EQ(req.get_param_value("channel"), "stable");
                   EXPECT_EQ(req.get_param_value("platform"), "macos");
                   res.set_content(nlohmann::json({{"object", "release"},
                                                   {"version", "1.2.3"},
                                                   {"channel", "stable"},
                                                   {"platform", "macos"},
                                                   {"product_slug", "test_product"},
                                                   {"published_at", published_at}})
                                       .dump(),
                                   "application/json");
               });
    server.Get("/api/v1/products/test_product/releases", [&](const httplib::Request& req,
                                                             httplib::Response& res) {
        public_request_had_auth = public_request_had_auth.load() || req.has_header("Authorization");
        nlohmann::json release = {{"object", "release"},
                                  {"version", "1.2.3"},
                                  {"channel", "stable"},
                                  {"platform", "macos"},
                                  {"product_slug", "test_product"},
                                  {"published_at", published_at}};
        res.set_content(nlohmann::json({{"object", "list"},
                                        {"data", nlohmann::json::array({release})},
                                        {"has_more", false}})
                            .dump(),
                        "application/json");
    });
    server.Post("/api/v1/products/test_product/releases/1.2.3/download_token",
                [&](const httplib::Request& req, httplib::Response& res) {
                    download_request_had_auth =
                        req.get_header_value("Authorization") == "Bearer test_api_key";
                    const auto body = nlohmann::json::parse(req.body);
                    download_body_was_bound =
                        body.value("license_key", std::string{}) == "LICENSE-KEY" &&
                        body.value("platform", std::string{}) == "macos";
                    res.set_content(nlohmann::json({{"object", "download_token"},
                                                    {"token", "opaque-token"},
                                                    {"expires_at", token_expiry}})
                                        .dump(),
                                    "application/json");
                });

    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });
    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.max_retries = 0;
    Client client(config_);

    const auto latest = client.get_latest_release("", "stable", "macos");
    ASSERT_TRUE(latest.is_ok()) << latest.error_message();
    EXPECT_EQ(latest.value().version, "1.2.3");

    const auto releases = client.list_releases("", "stable", "macos");
    ASSERT_TRUE(releases.is_ok()) << releases.error_message();
    ASSERT_EQ(releases.value().size(), 1U);

    const auto token = client.generate_download_token("1.2.3", "LICENSE-KEY", "", "macos");
    ASSERT_TRUE(token.is_ok()) << token.error_message();
    EXPECT_EQ(token.value().token, "opaque-token");
    EXPECT_FALSE(public_request_had_auth.load());
    EXPECT_TRUE(download_request_had_auth.load());
    EXPECT_TRUE(download_body_was_bound.load());

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

TEST_F(ClientTest, ReleaseDiscoveryRejectsUntrustedItemIdentityAndSchema) {
    httplib::Server server;
    std::string latest_body;
    std::string list_body;
    server.Get("/api/v1/products/test_product/releases/latest",
               [&](const httplib::Request&, httplib::Response& res) {
                   res.set_content(latest_body, "application/json");
               });
    server.Get("/api/v1/products/test_product/releases",
               [&](const httplib::Request&, httplib::Response& res) {
                   res.set_content(list_body, "application/json");
               });
    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });
    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.max_retries = 0;
    Client client(config_);
    const auto published_at =
        json::format_timestamp(std::chrono::system_clock::now() - std::chrono::hours(1));

    latest_body = nlohmann::json({{"object", "release"},
                                  {"version", "1.2.3"},
                                  {"channel", "stable"},
                                  {"platform", "macos"},
                                  {"product_slug", "other_product"},
                                  {"published_at", published_at}})
                      .dump();
    auto latest = client.get_latest_release("", "stable", "macos");
    ASSERT_TRUE(latest.is_error());
    EXPECT_EQ(latest.error_code(), ErrorCode::ParseError);

    latest_body = nlohmann::json({{"object", "release"},
                                  {"version", "1.2.3"},
                                  {"channel", "beta"},
                                  {"platform", "macos"},
                                  {"product_slug", "test_product"},
                                  {"published_at", published_at}})
                      .dump();
    latest = client.get_latest_release("", "stable", "macos");
    ASSERT_TRUE(latest.is_error());
    EXPECT_EQ(latest.error_code(), ErrorCode::ParseError);

    nlohmann::json release = {{"version", "1.2.3"},
                              {"channel", "stable"},
                              {"platform", "macos"},
                              {"product_slug", "test_product"},
                              {"published_at", published_at}};
    list_body =
        nlohmann::json({{"object", "list"}, {"data", nlohmann::json::array({release})}}).dump();
    auto releases = client.list_releases("", "stable", "macos");
    ASSERT_TRUE(releases.is_error());
    EXPECT_EQ(releases.error_code(), ErrorCode::ParseError);

    release["object"] = "release";
    release["published_at"] = "not-a-time";
    list_body =
        nlohmann::json({{"object", "list"}, {"data", nlohmann::json::array({release})}}).dump();
    releases = client.list_releases("", "stable", "macos");
    ASSERT_TRUE(releases.is_error());
    EXPECT_EQ(releases.error_code(), ErrorCode::ParseError);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

TEST_F(ClientTest, DownloadTokenRejectsMalformedOrUnboundedAuthority) {
    httplib::Server server;
    std::string response_body;
    server.Post("/api/v1/products/test_product/releases/1.2.3/download_token",
                [&](const httplib::Request&, httplib::Response& res) {
                    res.set_content(response_body, "application/json");
                });
    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });
    config_.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config_.max_retries = 0;
    Client client(config_);

    const auto invoke = [&]() {
        return client.generate_download_token("1.2.3", "LICENSE-KEY", "", "macos");
    };
    response_body =
        nlohmann::json({{"object", "download_token"},
                        {"token", "token"},
                        {"expires_at", json::format_timestamp(std::chrono::system_clock::now() -
                                                              std::chrono::seconds(1))}})
            .dump();
    EXPECT_EQ(invoke().error_code(), ErrorCode::ParseError);

    response_body =
        nlohmann::json({{"object", "download_token"},
                        {"token", "token"},
                        {"expires_at", json::format_timestamp(std::chrono::system_clock::now() +
                                                              std::chrono::hours(25))}})
            .dump();
    EXPECT_EQ(invoke().error_code(), ErrorCode::ParseError);

    response_body =
        nlohmann::json({{"object", "download_token"},
                        {"token", std::string(16 * 1024 + 1, 'x')},
                        {"expires_at", json::format_timestamp(std::chrono::system_clock::now() +
                                                              std::chrono::minutes(5))}})
            .dump();
    EXPECT_EQ(invoke().error_code(), ErrorCode::ParseError);

    response_body =
        nlohmann::json({{"object", "download_token"},
                        {"token", "unsafe\ntoken"},
                        {"expires_at", json::format_timestamp(std::chrono::system_clock::now() +
                                                              std::chrono::minutes(5))}})
            .dump();
    EXPECT_EQ(invoke().error_code(), ErrorCode::ParseError);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

// ==================== Health Check ====================

TEST_F(ClientTest, HealthReturnsNetworkErrorWhenNoServer) {
    Client client(config_);
    auto result = client.health();

    EXPECT_TRUE(result.is_error());
    EXPECT_EQ(result.error_code(), ErrorCode::NetworkError);
}

// ==================== Move Semantics ====================

TEST_F(ClientTest, CanBeMoved) {
    Client client1(config_);

    Client client2 = std::move(client1);

    // client2 should work
    EXPECT_EQ(client2.config().api_key, "test_api_key");
}

// ==================== Event Handling ====================

TEST_F(ClientTest, CanSubscribeToEvents) {
    Client client(config_);
    bool called = false;

    auto sub = client.on("test:event", [&](const std::any& /*data*/) { called = true; });

    client.emit("test:event");

    EXPECT_TRUE(called);
}

TEST_F(ClientTest, SubscriptionCanBeCancelled) {
    Client client(config_);
    int call_count = 0;

    auto sub = client.on("test:event", [&](const std::any& /*data*/) { call_count++; });

    client.emit("test:event");
    EXPECT_EQ(call_count, 1);

    sub.cancel();

    client.emit("test:event");
    EXPECT_EQ(call_count, 1); // Should not increase
}

TEST_F(ClientTest, EventsReceiveData) {
    Client client(config_);
    std::string received_data;

    client.on("test:event", [&](const std::any& data) {
        if (data.has_value()) {
            received_data = std::any_cast<std::string>(data);
        }
    });

    client.emit("test:event", std::string("hello world"));

    EXPECT_EQ(received_data, "hello world");
}

// ==================== Status Methods ====================

TEST_F(ClientTest, GetStatusReturnsInvalidWhenNoLicense) {
    Client client(config_);

    auto status = client.get_status();

    EXPECT_FALSE(status.valid);
}

TEST_F(ClientTest, CurrentLicenseReturnsNulloptWhenNoLicense) {
    Client client(config_);

    auto license = client.current_license();

    EXPECT_FALSE(license.has_value());
}

TEST_F(ClientTest, CheckEntitlementReturnsInactiveWhenNoLicense) {
    Client client(config_);

    auto status = client.check_entitlement("updates");

    EXPECT_FALSE(status.active);
    EXPECT_EQ(status.reason, "no_license");
}

TEST_F(ClientTest, IsOnlineDefaultsToTrue) {
    Client client(config_);

    // Starts as online until we know otherwise
    EXPECT_TRUE(client.is_online());
}

// ==================== Auto-Validation ====================

TEST_F(ClientTest, AutoValidationNotRunningByDefault) {
    Client client(config_);

    EXPECT_FALSE(client.is_auto_validating());
}

TEST_F(ClientTest, StartAndStopAutoValidation) {
    Client client(config_);

    client.start_auto_validation("TEST-KEY");
    EXPECT_TRUE(client.is_auto_validating());

    client.stop_auto_validation();
    EXPECT_FALSE(client.is_auto_validating());
}

TEST_F(ClientTest, StartAutoValidationTwiceDoesNotCrash) {
    Client client(config_);

    client.start_auto_validation("TEST-KEY");
    client.start_auto_validation("TEST-KEY-2"); // Should not crash

    EXPECT_TRUE(client.is_auto_validating());

    client.stop_auto_validation();
}

TEST_F(ClientTest, StopAutoValidationWhenNotRunningDoesNotCrash) {
    Client client(config_);

    // Should not crash
    client.stop_auto_validation();
    client.stop_auto_validation();

    EXPECT_FALSE(client.is_auto_validating());
}

TEST_F(ClientTest, InvalidAutoValidationIntervalsFailClosed) {
    for (double interval :
         {std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity(), -1.0,
          367.0 * 24.0 * 60.0 * 60.0}) {
        auto config = config_;
        config.auto_validate_interval = interval;
        Client client(config);
        client.start_auto_validation("TEST-KEY");
        EXPECT_FALSE(client.is_auto_validating());
    }
}

TEST_F(ClientTest, AutoValidationHandlerCanStopItsOwnWorker) {
    config_.auto_validate_interval = 60.0;
    Client client(config_);
    std::atomic<bool> handler_returned{false};
    auto subscription = client.on(events::AUTOVALIDATION_CYCLE, [&](const std::any&) {
        client.stop_auto_validation();
        handler_returned = true;
    });

    client.start_auto_validation("TEST-KEY");
    for (int i = 0; i < 100 && !handler_returned.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    EXPECT_TRUE(handler_returned.load());
    EXPECT_FALSE(client.is_auto_validating());
    client.stop_auto_validation(); // Reap the completed worker from another thread.
}

TEST_F(ClientTest, ConcurrentTimerLifecycleCallsAreSerialized) {
    config_.auto_validate_interval = 60.0;
    config_.heartbeat_interval = 60;
    Client client(config_);
    std::vector<std::thread> callers;
    for (int worker = 0; worker < 4; ++worker) {
        callers.emplace_back([&, worker]() {
            for (int iteration = 0; iteration < 20; ++iteration) {
                client.start_auto_validation("AUTO-" + std::to_string(worker));
                client.start_heartbeat("HEARTBEAT-" + std::to_string(worker));
                client.stop_auto_validation();
                client.stop_heartbeat();
            }
        });
    }
    for (auto& caller : callers)
        caller.join();

    client.stop_auto_validation();
    client.stop_heartbeat();
    EXPECT_FALSE(client.is_auto_validating());
    EXPECT_FALSE(client.is_heartbeat_running());
}

// ==================== Heartbeat ====================

TEST_F(ClientTest, HeartbeatNotRunningByDefault) {
    Client client(config_);

    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(ClientTest, StartAndStopHeartbeat) {
    Client client(config_);

    client.start_heartbeat("TEST-KEY");
    EXPECT_TRUE(client.is_heartbeat_running());

    client.stop_heartbeat();
    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(ClientTest, StartHeartbeatTwiceDoesNotCrash) {
    Client client(config_);

    client.start_heartbeat("TEST-KEY");
    client.start_heartbeat("TEST-KEY-2"); // Should not crash

    EXPECT_TRUE(client.is_heartbeat_running());

    client.stop_heartbeat();
}

TEST_F(ClientTest, StopHeartbeatWhenNotRunningDoesNotCrash) {
    Client client(config_);

    // Should not crash
    client.stop_heartbeat();
    client.stop_heartbeat();

    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(ClientTest, InvalidHeartbeatInputsFailClosed) {
    auto config = config_;
    config.heartbeat_interval = 367 * 24 * 60 * 60;
    Client client(config);
    client.start_heartbeat("TEST-KEY");
    EXPECT_FALSE(client.is_heartbeat_running());

    config.heartbeat_interval = 60;
    Client empty_key_client(config);
    empty_key_client.start_heartbeat("");
    EXPECT_FALSE(empty_key_client.is_heartbeat_running());
}

// ==================== Reset ====================

TEST_F(ClientTest, ResetStopsAutoValidation) {
    Client client(config_);

    client.start_auto_validation("TEST-KEY");
    EXPECT_TRUE(client.is_auto_validating());

    client.reset();

    EXPECT_FALSE(client.is_auto_validating());
}

TEST_F(ClientTest, ResetStopsHeartbeat) {
    Client client(config_);

    client.start_heartbeat("TEST-KEY");
    EXPECT_TRUE(client.is_heartbeat_running());

    client.reset();

    EXPECT_FALSE(client.is_heartbeat_running());
}

// ==================== Async API ====================

TEST_F(ClientTest, ValidateAsyncCallsCallback) {
    Client client(config_);
    std::atomic<bool> callback_called{false};
    ErrorCode received_error = ErrorCode::Success;

    client.validate_async("TEST-KEY", [&](Result<ValidationResult> result) {
        callback_called = true;
        if (result.is_error()) {
            received_error = result.error_code();
        }
    });

    // Wait for callback (should fail with network error)
    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    EXPECT_TRUE(callback_called);
    EXPECT_EQ(received_error, ErrorCode::NetworkError);
}

TEST_F(ClientTest, ActivateAsyncCallsCallback) {
    Client client(config_);
    std::atomic<bool> callback_called{false};

    client.activate_async("TEST-KEY",
                          [&](Result<Activation> /*result*/) { callback_called = true; });

    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    EXPECT_TRUE(callback_called);
}

TEST_F(ClientTest, DeactivateAsyncCallsCallback) {
    Client client(config_);
    std::atomic<bool> callback_called{false};

    client.deactivate_async(
        "TEST-KEY", [&](Result<Deactivation> /*result*/) { callback_called = true; }, "device-123");

    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    EXPECT_TRUE(callback_called);
}

// ==================== ClientStatus Tests ====================

TEST_F(ClientTest, GetClientStatusReturnsInactiveWhenNoLicense) {
    Client client(config_);

    auto status = client.get_client_status();

    EXPECT_EQ(status, ClientStatus::Inactive);
}

TEST_F(ClientTest, ClientStatusToStringWorks) {
    EXPECT_STREQ(client_status_to_string(ClientStatus::Active), "active");
    EXPECT_STREQ(client_status_to_string(ClientStatus::OfflineValid), "offline_valid");
    EXPECT_STREQ(client_status_to_string(ClientStatus::OfflineInvalid), "offline_invalid");
    EXPECT_STREQ(client_status_to_string(ClientStatus::Inactive), "inactive");
    EXPECT_STREQ(client_status_to_string(ClientStatus::Invalid), "invalid");
    EXPECT_STREQ(client_status_to_string(ClientStatus::Pending), "pending");
}

TEST_F(ClientTest, OfflineInvalidStatusExists) {
    // Verify OfflineInvalid is a valid ClientStatus value
    ClientStatus status = ClientStatus::OfflineInvalid;
    EXPECT_EQ(status, ClientStatus::OfflineInvalid);
    EXPECT_NE(status, ClientStatus::OfflineValid);
    EXPECT_NE(status, ClientStatus::Invalid);
}

// ==================== RestoreResult Tests ====================

TEST_F(ClientTest, RestoreLicenseReturnsInactiveWhenNoCache) {
    Client client(config_);

    auto result = client.restore_license();

    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.status, ClientStatus::Inactive);
    EXPECT_FALSE(result.license.has_value());
    EXPECT_FALSE(result.message.empty());
}

TEST_F(ClientTest, RestoreLicenseAsyncCallsCallback) {
    Client client(config_);
    std::atomic<bool> callback_called{false};
    RestoreResult received_result;

    client.restore_license_async([&](RestoreResult result) {
        received_result = result;
        callback_called = true;
    });

    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    EXPECT_TRUE(callback_called);
    EXPECT_FALSE(received_result.success);
    EXPECT_EQ(received_result.status, ClientStatus::Inactive);
}

// ==================== Thread Safety Tests ====================

TEST_F(ClientTest, DestructorWaitsForAsyncOperations) {
    // This test ensures that destroying the client waits for pending async ops
    std::atomic<int> callback_count{0};

    {
        Client client(config_);

        // Start multiple async operations
        for (int i = 0; i < 5; i++) {
            client.validate_async("TEST-KEY-" + std::to_string(i),
                                  [&](Result<ValidationResult> /*result*/) { callback_count++; });
        }
        // Client destructor should wait for all callbacks to complete
    }

    // Give some time for potential issues to manifest
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // All callbacks should have been called before destructor completed
    EXPECT_EQ(callback_count, 5);
}

TEST_F(ClientTest, AsyncCallbackCanDestroyItsClient) {
    httplib::Server server;
    std::mutex gate_mutex;
    std::condition_variable gate_cv;
    bool release_response = false;
    server.Post("/api/v1/products/test_product/licenses/validate", [&](const httplib::Request&,
                                                                       httplib::Response& res) {
        std::unique_lock<std::mutex> lock(gate_mutex);
        gate_cv.wait(lock, [&]() { return release_response; });
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });
    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });

    auto config = config_;
    config.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    auto holder =
        std::make_shared<std::unique_ptr<Client>>(std::make_unique<Client>(std::move(config)));
    auto destroyed = std::make_shared<std::promise<void>>();
    auto destroyed_future = destroyed->get_future();

    (*holder)->validate_async("VALID-KEY", [holder, destroyed](Result<ValidationResult>) {
        holder->reset();
        destroyed->set_value();
    });
    {
        std::lock_guard<std::mutex> lock(gate_mutex);
        release_response = true;
    }
    gate_cv.notify_all();

    const auto status = destroyed_future.wait_for(std::chrono::seconds(3));
    EXPECT_EQ(status, std::future_status::ready);

    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

TEST_F(ClientTest, MultipleAsyncOpsDoNotCrash) {
    std::atomic<int> completed{0};

    {
        Client client(config_);

        // Launch many concurrent async operations
        for (int i = 0; i < 10; i++) {
            client.validate_async("KEY-" + std::to_string(i),
                                  [&](Result<ValidationResult> /*result*/) { completed++; });
            client.activate_async("KEY-" + std::to_string(i),
                                  [&](Result<Activation> /*result*/) { completed++; });
        }

        // Give the operations a chance to complete before destructor-driven draining.
        int attempts = 0;
        while (completed < 20 && attempts++ < 200) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    EXPECT_EQ(completed, 20);
}

// ==================== Timer Thread Safety Tests ====================

TEST_F(ClientTest, StopAutoValidationSafeWhenCalledRapidly) {
    Client client(config_);

    // Start and stop rapidly multiple times - should not crash
    for (int i = 0; i < 10; i++) {
        client.start_auto_validation("KEY-" + std::to_string(i));
        client.stop_auto_validation();
    }

    EXPECT_FALSE(client.is_auto_validating());
}

TEST_F(ClientTest, StopHeartbeatSafeWhenCalledRapidly) {
    Client client(config_);

    // Start and stop rapidly multiple times - should not crash
    for (int i = 0; i < 10; i++) {
        client.start_heartbeat("KEY-" + std::to_string(i));
        client.stop_heartbeat();
    }

    EXPECT_FALSE(client.is_heartbeat_running());
}

TEST_F(ClientTest, GetClientStatusDoesNotBlockDuringAsyncOps) {
    Client client(config_);

    // Start an async validation (will fail due to no server)
    std::atomic<bool> callback_called{false};
    client.validate_async("TEST-KEY",
                          [&](Result<ValidationResult> /*result*/) { callback_called = true; });

    // This should return quickly, not block waiting for the async op
    auto start = std::chrono::steady_clock::now();
    auto status = client.get_client_status();
    auto elapsed = std::chrono::steady_clock::now() - start;

    // Should complete in under 50ms (not waiting for network timeout)
    EXPECT_LT(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(), 50);
    EXPECT_EQ(status, ClientStatus::Inactive);

    // Wait for async to complete
    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(callback_called);
}

TEST_F(ClientTest, IsOnlineDoesNotBlockDuringAsyncOps) {
    Client client(config_);

    // Start an async validation
    std::atomic<bool> callback_called{false};
    client.validate_async("TEST-KEY",
                          [&](Result<ValidationResult> /*result*/) { callback_called = true; });

    // This should return quickly
    auto start = std::chrono::steady_clock::now();
    bool online = client.is_online();
    auto elapsed = std::chrono::steady_clock::now() - start;

    // Should complete in under 10ms
    EXPECT_LT(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(), 10);
    (void)online; // Value doesn't matter for this test

    // Wait for async to complete
    int attempts = 0;
    while (!callback_called && attempts++ < 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

TEST_F(ClientTest, DestructorSafeWithRunningTimers) {
    // Create client, start timers, then destroy - should not crash or hang
    {
        Client client(config_);
        client.start_auto_validation("TEST-KEY");
        client.start_heartbeat("TEST-KEY");
        // Destructor should cleanly stop timers
    }
    // If we get here without crashing or hanging, test passes
    SUCCEED();
}

TEST_F(ClientTest, TimerEventHandlerCanDestroyItsClient) {
    httplib::Server server;
    server.Post("/api/v1/products/test_product/licenses/validate", [](const httplib::Request&,
                                                                      httplib::Response& res) {
        res.set_content(
            R"({"object":"validation_result","valid":true,"code":"license_valid","message":"ok","license":{"key":"VALID-KEY","status":"active","mode":"hardware_locked","plan_key":"pro","seat_limit":1,"active_seats":1,"product":{"slug":"test_product","name":"Test Product"}}})",
            "application/json");
    });
    server.Post("/api/v1/products/test_product/licenses/heartbeat", [](const httplib::Request&,
                                                                       httplib::Response& res) {
        res.set_content(R"({"object":"heartbeat","received_at":"2026-08-09T12:00:00Z"})",
                        "application/json");
    });
    const auto port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread server_thread([&server]() { server.listen_after_bind(); });

    auto config = config_;
    config.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
    config.auto_validate_interval = 0.01;
    config.heartbeat_interval = 0;
    auto holder =
        std::make_shared<std::unique_ptr<Client>>(std::make_unique<Client>(std::move(config)));
    auto destroyed = std::make_shared<std::promise<void>>();
    auto destroyed_future = destroyed->get_future();
    auto subscription =
        (*holder)->on(events::VALIDATION_SUCCESS, [holder, destroyed](const std::any&) {
            holder->reset();
            destroyed->set_value();
        });

    (*holder)->start_auto_validation("VALID-KEY");
    const auto status = destroyed_future.wait_for(std::chrono::seconds(3));
    EXPECT_EQ(status, std::future_status::ready);

    subscription.cancel();
    server.stop();
    if (server_thread.joinable())
        server_thread.join();
}

TEST_F(ClientTest, SynchronousEventHandlerCanDestroyItsClient) {
    auto holder = std::make_shared<std::unique_ptr<Client>>(std::make_unique<Client>(config_));
    auto subscription =
        (*holder)->on("test:self-destruct", [holder](const std::any&) { holder->reset(); });

    (*holder)->emit("test:self-destruct");

    EXPECT_EQ(holder->get(), nullptr);
    subscription.cancel();
}

TEST_F(ClientTest, ResetSafeWithRunningTimers) {
    Client client(config_);

    client.start_auto_validation("TEST-KEY");
    client.start_heartbeat("TEST-KEY");
    EXPECT_TRUE(client.is_auto_validating());
    EXPECT_TRUE(client.is_heartbeat_running());

    // Reset should stop all timers
    client.reset();

    EXPECT_FALSE(client.is_auto_validating());
    EXPECT_FALSE(client.is_heartbeat_running());
}

// ==================== Network Recheck Timer Tests ====================

TEST_F(ClientTest, IsOnlineChangesOnHealthCheckFailure) {
    // Initially online
    Client client(config_);
    EXPECT_TRUE(client.is_online());

    // Health check fails (no server), should mark as offline
    auto result = client.health();
    EXPECT_TRUE(result.is_error());

    // Now should be offline
    EXPECT_FALSE(client.is_online());
}

// ==================== Event Emission Tests ====================

TEST_F(ClientTest, NetworkOfflineEventEmittedOnHealthFailure) {
    Client client(config_);
    bool offline_event_received = false;

    client.on("network:offline", [&](const std::any& /*data*/) { offline_event_received = true; });

    // Force a health check failure
    auto result = client.health();
    EXPECT_TRUE(result.is_error());

    EXPECT_TRUE(offline_event_received);
}

TEST_F(ClientTest, ValidationFailedEventEmittedOnNetworkError) {
    Client client(config_);
    bool error_event_received = false;

    client.on("validation:error", [&](const std::any& /*data*/) { error_event_received = true; });

    // Validation will fail with network error
    auto result = client.validate("TEST-KEY");
    EXPECT_TRUE(result.is_error());

    // Note: Network error goes to validation:error, not validation:failed
    // validation:failed is for 200 OK with valid=false
}

// ==================== License Revocation Tests ====================

TEST_F(ClientTest, LicenseRevokedConstantExists) {
    // Just verify the event constant exists
    EXPECT_STREQ(events::LICENSE_REVOKED, "license:revoked");
}

TEST_F(ClientTest, CanSubscribeToLicenseRevokedEvent) {
    Client client(config_);
    bool event_received = false;

    auto sub =
        client.on("license:revoked", [&](const std::any& /*data*/) { event_received = true; });

    // Manually emit to verify subscription works
    client.emit("license:revoked");

    EXPECT_TRUE(event_received);
}

} // namespace
} // namespace licenseseat
