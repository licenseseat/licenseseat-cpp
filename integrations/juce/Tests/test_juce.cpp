#include "LicenseSeatJuce.h"
#include "LicenseSeatJuceStandalone.h"
#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <map>
#include <thread>

namespace {
class JuceAdapterTest : public testing::Test {
  protected:
    juce::ScopedJuceInitialiser_GUI juce;
    httplib::Server server;
    std::thread worker;
    std::atomic<int> status{200};
    std::atomic<int> validations{0};
    licenseseat::Config config;

    void SetUp() override {
        server.Get("/api/v1/health", [](const auto&, auto& response) {
            response.set_content(R"({"status":"ok"})", "application/json");
        });
        server.Post("/api/v1/products/synth/licenses/activate", [](const auto& req, auto& res) {
            const auto body = nlohmann::json::parse(req.body);
            const auto key = body.at("license_key");
            if (key != "KEY-123") {
                const auto code = key == "ORG" ? "organization_limit_reached"
                                  : key == "SEAT" ? "seat_limit_exceeded"
                                  : key == "INPUT" ? "validation_failed"
                                                   : "invalid code";
                nlohmann::json error{{"error", {{"code", code}, {"message", "Declined"}}}};
                res.status = 422;
                res.set_content(error.dump(), "application/json");
                return;
            }
            const nlohmann::json activation{
                {"object", "activation"}, {"id", "fixture-activation"}, {"license_key", key},
                {"fingerprint", body.at("fingerprint")}, {"activated_at", "2026-09-01T12:00:00Z"}};
            res.status = 201;
            res.set_content(activation.dump(), "application/json");
        });
        server.Post("/api/v1/products/synth/licenses/validate", [this](const auto&, auto& response) {
            ++validations;
            const auto code = status.load();
            if (code == 200) {
                response.set_content(
                    R"({"object":"validation_result","valid":true,"license":{"key":"KEY-123","status":"active","mode":"hardware_locked","plan_key":"pro","product":{"slug":"synth","name":"Synth"}}})",
                    "application/json");
            } else if (code == 0) {
                response.set_content(
                    R"({"object":"validation_result","valid":false,"code":"version_not_entitled"})",
                    "application/json");
            } else {
                response.status = code;
                response.set_content(code == 501
                    ? R"({"error":{"code":"floating_not_implemented","message":"Unavailable"}})"
                    : R"({"error":{"code":"server_error","message":"Retry later"}})",
                    "application/json");
            }
        });
        const auto port = server.bind_to_any_port("127.0.0.1");
        ASSERT_GT(port, 0);
        worker = std::thread([this] { server.listen_after_bind(); });
        server.wait_until_ready();
        config.api_key = "test-key";
        config.product_slug = "synth";
        config.storage_path = (std::filesystem::temp_directory_path() /
            ("licenseseat-juce-" + std::to_string(port))).string();
        config.api_url = "http://127.0.0.1:" + std::to_string(port) + "/api/v1";
        config.allow_insecure_http = true;
        config.timeout_seconds = 2;
        config.max_retries = 0;
        config.auto_validate_interval = 0;
        config.heartbeat_interval = 0;
        config.telemetry_enabled = false;
    }

    void TearDown() override {
        server.stop();
        if (worker.joinable())
            worker.join();
        if (!config.storage_path.empty())
            std::filesystem::remove_all(config.storage_path);
    }

    static bool waitFor(bool& done) {
        for (int i = 0; i < 300 && !done; ++i)
            juce::MessageManager::getInstance()->runDispatchLoopUntil(10);
        return done;
    }
};

TEST_F(JuceAdapterTest, BothAdaptersKeepActivationCodesOnTheirOwnMessageThreadCallbacks) {
    LicenseSeatJuce recommended(config);
    LicenseSeatJuceStandalone compat(config);
    for (const auto& [key, expected] : std::map<std::string, std::string>{
             {"ORG", "organization_limit_reached"}, {"SEAT", "seat_limit_exceeded"},
             {"INPUT", "validation_failed"}, {"BAD", ""}}) {
        SCOPED_TRACE(key);
        bool done = false;
        recommended.activateWithDetailsAsync(
            juce::String(key), [&](bool ok, const juce::String& message, const juce::String& code) {
                EXPECT_TRUE(juce::MessageManager::getInstance()->isThisTheMessageThread());
                EXPECT_FALSE(ok);
                EXPECT_EQ("Declined", message.toStdString());
                EXPECT_EQ(expected, code.toStdString());
                done = true;
            });
        ASSERT_TRUE(waitFor(done));
        done = false;
        compat.activateWithDetailsAsync(juce::String(key), [&](const auto& details) {
            EXPECT_TRUE(juce::MessageManager::getInstance()->isThisTheMessageThread());
            EXPECT_FALSE(details.result.success);
            EXPECT_EQ("Declined", details.result.message.toStdString());
            EXPECT_EQ(expected, details.apiErrorCode.toStdString());
            done = true;
        });
        ASSERT_TRUE(waitFor(done));
        const auto details = compat.activateWithDetails(juce::String(key));
        EXPECT_FALSE(details.result.success);
        EXPECT_EQ(expected, details.apiErrorCode.toStdString());
    }

    bool done = false;
    recommended.activateAsync("ORG", [&](bool ok, const juce::String& message) {
        EXPECT_FALSE(ok);
        EXPECT_EQ("Declined", message.toStdString());
        done = true;
    });
    ASSERT_TRUE(waitFor(done));
    done = false;
    compat.activateAsync("SEAT", [&](const auto& result) {
        EXPECT_FALSE(result.success);
        EXPECT_EQ("Declined", result.message.toStdString());
        done = true;
    });
    ASSERT_TRUE(waitFor(done));
    EXPECT_EQ(0, validations.load());
    EXPECT_FALSE(recommended.isValid());
    EXPECT_FALSE(compat.isValid());
}

TEST_F(JuceAdapterTest, FollowUpValidationKeepsActivationIdentityAndHasNoActivationErrorCode) {
    config.offline_fallback_mode = licenseseat::OfflineFallbackMode::Disabled;
    LicenseSeatJuce recommended(config);
    LicenseSeatJuceStandalone compat(config);
    for (int validationStatus : {200, 0}) {
        status = validationStatus;
        const bool valid = validationStatus == 200;
        bool done = false;
        recommended.activateWithDetailsAsync(
            "KEY-123", [&](bool ok, const juce::String&, const juce::String& code) {
                EXPECT_EQ(valid, ok);
                EXPECT_TRUE(code.isEmpty());
                done = true;
            });
        ASSERT_TRUE(waitFor(done));
        EXPECT_EQ(valid, recommended.isValid());
        done = false;
        compat.activateWithDetailsAsync("KEY-123", [&](const auto& details) {
            EXPECT_EQ(valid, details.result.success);
            EXPECT_TRUE(details.apiErrorCode.isEmpty());
            EXPECT_EQ("fixture-activation", details.result.activationId.toStdString());
            done = true;
        });
        ASSERT_TRUE(waitFor(done));
        EXPECT_EQ(valid, compat.isValid());
        const auto legacy = compat.activate("KEY-123");
        EXPECT_EQ(valid, legacy.success);
        EXPECT_EQ("fixture-activation", legacy.activationId.toStdString());
    }
    EXPECT_EQ(6, validations.load());
}

TEST_F(JuceAdapterTest, BothFormatsUseTheCoreFingerprintAndCanRestoreEachOthersCache) {
    const auto fingerprint = licenseseat::Client(config).fingerprint();
    ASSERT_FALSE(fingerprint.empty());
    {
        LicenseSeatJuceStandalone compat(config);
        EXPECT_EQ(fingerprint, compat.getDeviceId().toStdString());
        EXPECT_FALSE(compat.isValid());
        ASSERT_TRUE(compat.validate("KEY-123").valid);
    }
    {
        LicenseSeatJuce recommended(config);
        EXPECT_EQ(fingerprint, recommended.getDeviceId().toStdString());
        bool done = false;
        recommended.restoreAsync([&](bool success, const juce::String&) {
            EXPECT_TRUE(juce::MessageManager::getInstance()->isThisTheMessageThread());
            EXPECT_TRUE(success);
            done = true;
        });
        ASSERT_TRUE(waitFor(done));
        EXPECT_TRUE(recommended.isValid());
        EXPECT_EQ("KEY-123", recommended.getLicenseKey().toStdString());
    }
    LicenseSeatJuceStandalone compat(config);
    bool done = false;
    compat.restoreAsync([&](const auto& restored) {
        EXPECT_TRUE(restored.valid);
        done = true;
    });
    ASSERT_TRUE(waitFor(done));
    EXPECT_TRUE(compat.isValid());
    EXPECT_TRUE(compat.getCachedResult().valid);
    compat.reset();
    EXPECT_FALSE(compat.isValid());
}

TEST_F(JuceAdapterTest, CompatKeepsTheSameGrantOnOutageButFailsClosedOnDenial) {
    LicenseSeatJuceStandalone compat(config);
    status = 503;
    EXPECT_FALSE(compat.validate("KEY-123").valid);
    EXPECT_FALSE(compat.isValid());
    status = 200;
    ASSERT_TRUE(compat.validate("KEY-123").valid);
    for (int error : {503, 408}) {
        status = error;
        EXPECT_FALSE(compat.validate("KEY-123").valid);
        EXPECT_TRUE(compat.isValid());
        EXPECT_TRUE(compat.getCachedResult().valid);
    }
    status = 501;
    EXPECT_FALSE(compat.validate("KEY-123").valid);
    EXPECT_FALSE(compat.isValid());
    status = 200;
    ASSERT_TRUE(compat.validate("KEY-123").valid);
    status = 503;
    EXPECT_FALSE(compat.validate("OTHER-KEY").valid);
    EXPECT_FALSE(compat.isValid());
}

TEST_F(JuceAdapterTest, AsyncCheckReportsFailuresIndependentlyOfSessionAccess) {
    LicenseSeatJuce recommended(config);
    for (int code : {200, 503, 408, 0, 503}) {
        status = code;
        bool done = false;
        const bool previouslyValid = recommended.isValid();
        recommended.validateAsync("KEY-123", [&](bool success, const juce::String&) {
            EXPECT_EQ(code == 200, success);
            done = true;
        });
        ASSERT_TRUE(waitFor(done));
        EXPECT_EQ(code == 200 || (previouslyValid && code != 0), recommended.isValid());
    }
}

TEST_F(JuceAdapterTest, ExpiredOfflineGrantsAreNeverKeptAliveByAnOutage) {
    licenseseat_juce::Session session(config);
    licenseseat::ValidationResult result;
    result.valid = true;
    result.offline = true;
    result.license = session.client.validate("KEY-123").value().license;
    using Result = licenseseat::Result<licenseseat::ValidationResult>;
    EXPECT_FALSE(session.apply("KEY-123", Result::ok(result)));
    result.offline_valid_until = 1;
    EXPECT_FALSE(session.apply("KEY-123", Result::ok(result)));
    EXPECT_FALSE(session.apply("KEY-123", Result::error(licenseseat::ErrorCode::NetworkError)));
    EXPECT_FALSE(session.active());
}
} // namespace
