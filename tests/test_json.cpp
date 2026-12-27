#include <gtest/gtest.h>
#include <licenseseat/json.hpp>

namespace licenseseat {
namespace json {
namespace {

// ==================== Strict Parser Tests ====================

TEST(JsonStrictParserTest, RejectsDuplicateObjectKeysAtAnyDepth) {
    EXPECT_THROW((void)parse_strict(R"({"outer":{"key":1,"key":2}})"), std::invalid_argument);
}

TEST(JsonStrictParserTest, RejectsOversizedAndDeeplyNestedDocuments) {
    EXPECT_THROW((void)parse_strict("{}", 1), std::invalid_argument);

    std::string deeply_nested(34, '[');
    deeply_nested += "0";
    deeply_nested.append(34, ']');
    EXPECT_THROW((void)parse_strict(deeply_nested), std::invalid_argument);
}

TEST(JsonStrictParserTest, RejectsUnsafeOrOversizedObjectKeys) {
    EXPECT_THROW((void)parse_strict(R"({"\u0001":true})"), std::invalid_argument);
    EXPECT_THROW((void)parse_strict("{\"" + std::string(MAX_JSON_KEY_BYTES + 1, 'a') + "\":true}"),
                 std::invalid_argument);
}

// ==================== Timestamp Tests ====================

TEST(JsonTimestampTest, ParseValidTimestamp) {
    auto ts = parse_timestamp("2026-01-19T12:00:00Z");

    EXPECT_TRUE(ts.has_value());
}

TEST(JsonTimestampTest, ParseEmptyTimestamp) {
    auto ts = parse_timestamp("");

    EXPECT_FALSE(ts.has_value());
}

TEST(JsonTimestampTest, ParseInvalidTimestamp) {
    auto ts = parse_timestamp("invalid");

    EXPECT_FALSE(ts.has_value());
}

TEST(JsonTimestampTest, ParsesOffsetsAndFractionsAsUtc) {
    const auto utc = parse_timestamp("2026-01-19T09:30:00.125Z");
    const auto offset = parse_timestamp("2026-01-19T12:00:00.125+02:30");

    ASSERT_TRUE(utc.has_value());
    ASSERT_TRUE(offset.has_value());
    EXPECT_EQ(*utc, *offset);
}

TEST(JsonTimestampTest, RejectsInvalidCalendarAndNonRfc3339Values) {
    EXPECT_FALSE(parse_timestamp("2025-02-29T00:00:00Z").has_value());
    EXPECT_FALSE(parse_timestamp("2024-02-30T00:00:00Z").has_value());
    EXPECT_FALSE(parse_timestamp("2026-01-19 12:00:00Z").has_value());
    EXPECT_FALSE(parse_timestamp("2026-01-19T12:00:60Z").has_value());
    EXPECT_FALSE(parse_timestamp("2026-01-19T12:00:00z").has_value());
    EXPECT_FALSE(parse_timestamp("2026-01-19T12:00:00.1234567890Z").has_value());
}

TEST(JsonTimestampTest, FormatTimestamp) {
    auto now = std::chrono::system_clock::now();
    auto formatted = format_timestamp(now);

    EXPECT_FALSE(formatted.empty());
    EXPECT_TRUE(formatted.find('T') != std::string::npos);
    EXPECT_TRUE(formatted.find('Z') != std::string::npos);
}

TEST(JsonTimestampTest, ParseUnixTimestamp) {
    auto ts = parse_unix_timestamp(1737280800);

    auto time_t_val = std::chrono::system_clock::to_time_t(ts);
    EXPECT_EQ(time_t_val, 1737280800);
}

// ==================== Metadata Tests ====================

TEST(JsonMetadataTest, ParseEmptyObject) {
    nlohmann::json j = nlohmann::json::object();
    auto meta = parse_metadata(j);

    EXPECT_TRUE(meta.empty());
}

TEST(JsonMetadataTest, ParseStringValues) {
    nlohmann::json j = {{"key1", "value1"}, {"key2", "value2"}};
    auto meta = parse_metadata(j);

    EXPECT_EQ(meta.size(), static_cast<size_t>(2));
    EXPECT_EQ(meta["key1"], "value1");
    EXPECT_EQ(meta["key2"], "value2");
}

TEST(JsonMetadataTest, ParseMixedValues) {
    nlohmann::json j = {{"str", "hello"}, {"num", 42}, {"bool", true}};
    auto meta = parse_metadata(j);

    EXPECT_EQ(meta["str"], "hello");
    EXPECT_EQ(meta["num"], "42.000000"); // number to string
    EXPECT_EQ(meta["bool"], "true");
}

TEST(JsonMetadataTest, MetadataToJson) {
    Metadata meta{{"key1", "value1"}, {"key2", "value2"}};
    auto j = metadata_to_json(meta);

    EXPECT_TRUE(j.is_object());
    EXPECT_EQ(j["key1"], "value1");
    EXPECT_EQ(j["key2"], "value2");
}

// ==================== Entitlement Parsing Tests ====================

TEST(JsonEntitlementTest, OnlineVersionBoundsAreOptionalAndSurviveLicenseCacheRoundTrip) {
    auto legacy = parse_entitlement({{"key", "updates"}, {"below_version", nullptr}});
    EXPECT_FALSE(legacy.minimum_version);
    EXPECT_FALSE(legacy.below_version);

    auto license = parse_license({{"key", "TEST"},
                                  {"active_entitlements",
                                   {{{"key", "updates"},
                                     {"minimum_version", "3.2"},
                                     {"below_version", "4.0"}}}}});
    const auto stored = parse_license(license_to_json(license));
    ASSERT_EQ(1U, stored.active_entitlements().size());
    const auto& updates = stored.active_entitlements().front();
    EXPECT_EQ("3.2", updates.minimum_version);
    EXPECT_EQ("4.0", updates.below_version);
}

TEST(JsonEntitlementTest, ParseEntitlementWithExpiry) {
    nlohmann::json j = {{"key", "updates"}, {"expires_at", "2027-01-01T00:00:00Z"}};

    auto ent = parse_entitlement(j);

    EXPECT_EQ(ent.key, "updates");
    EXPECT_TRUE(ent.expires_at.has_value());
}

TEST(JsonEntitlementTest, ParseEntitlementWithUnixExpiry) {
    nlohmann::json j = {{"key", "support"}, {"expires_at", 1768816800}};

    auto ent = parse_entitlement(j);

    EXPECT_EQ(ent.key, "support");
    EXPECT_TRUE(ent.expires_at.has_value());
}

TEST(JsonEntitlementTest, ParseEntitlementWithMetadata) {
    nlohmann::json j = {{"key", "premium"}, {"metadata", {{"tier", "gold"}}}};

    auto ent = parse_entitlement(j);

    EXPECT_EQ(ent.key, "premium");
    EXPECT_EQ(ent.metadata.at("tier"), "gold");
}

TEST(JsonEntitlementTest, RejectsMalformedOrOutOfRangeExpiry) {
    EXPECT_THROW((void)parse_entitlement({{"key", "updates"}, {"expires_at", "not-a-time"}}),
                 std::invalid_argument);
    EXPECT_THROW((void)parse_entitlement({{"key", "updates"}, {"expires_at", 1.5}}),
                 std::invalid_argument);
    EXPECT_THROW((void)parse_entitlement({{"key", "updates"}, {"expires_at", -1}}),
                 std::invalid_argument);
    EXPECT_THROW((void)parse_entitlement({{"key", "updates"}, {"expires_at", 253402300800LL}}),
                 std::invalid_argument);
}

TEST(JsonEntitlementTest, ParseEntitlementsArray) {
    nlohmann::json j = nlohmann::json::array({{{"key", "updates"}}, {{"key", "support"}}});

    auto ents = parse_entitlements(j);

    EXPECT_EQ(ents.size(), static_cast<size_t>(2));
    EXPECT_EQ(ents[0].key, "updates");
    EXPECT_EQ(ents[1].key, "support");
}

// ==================== Product Parsing Tests ====================

TEST(JsonProductTest, ParseProduct) {
    nlohmann::json j = {{"slug", "my-app"}, {"name", "My Application"}};

    auto product = parse_product(j);

    EXPECT_EQ(product.slug, "my-app");
    EXPECT_EQ(product.name, "My Application");
}

// ==================== License Parsing Tests ====================

TEST(JsonLicenseTest, ParseFullLicense) {
    nlohmann::json j = {{"key", "KEY-123"},
                        {"status", "active"},
                        {"mode", "hardware_locked"},
                        {"plan_key", "pro-annual"},
                        {"seat_limit", 5},
                        {"active_seats", 2},
                        {"starts_at", "2026-01-01T00:00:00Z"},
                        {"expires_at", "2027-01-01T00:00:00Z"},
                        {"active_entitlements", {{{"key", "updates"}}}},
                        {"metadata", {{"customer", "test"}}},
                        {"product", {{"slug", "my-app"}, {"name", "My App"}}}};

    auto license = parse_license(j);

    EXPECT_EQ(license.key(), "KEY-123");
    EXPECT_EQ(license.status(), LicenseStatus::Active);
    EXPECT_EQ(license.mode(), LicenseMode::HardwareLocked);
    EXPECT_EQ(license.plan_key(), "pro-annual");
    EXPECT_TRUE(license.seat_limit().has_value());
    EXPECT_EQ(license.seat_limit().value(), 5);
    EXPECT_EQ(license.active_seats(), 2);
    EXPECT_TRUE(license.starts_at().has_value());
    EXPECT_TRUE(license.expires_at().has_value());
    EXPECT_EQ(license.active_entitlements().size(), static_cast<size_t>(1));
    EXPECT_EQ(license.metadata().at("customer"), "test");
    EXPECT_EQ(license.product().slug, "my-app");
}

TEST(JsonLicenseTest, ParsePartialLicense) {
    nlohmann::json j = {{"key", "KEY-456"}, {"status", "expired"}};

    auto license = parse_license(j);

    EXPECT_EQ(license.key(), "KEY-456");
    EXPECT_EQ(license.status(), LicenseStatus::Expired);
    EXPECT_EQ(license.mode(), LicenseMode::Unknown);
    EXPECT_TRUE(license.plan_key().empty());
}

TEST(JsonLicenseTest, ParseLicenseWithNullDates) {
    nlohmann::json j = {
        {"key", "KEY-789"}, {"status", "active"}, {"starts_at", nullptr}, {"expires_at", nullptr}};

    auto license = parse_license(j);

    EXPECT_FALSE(license.starts_at().has_value());
    EXPECT_FALSE(license.expires_at().has_value());
}

TEST(JsonLicenseTest, ParseLicenseWithNullSeatLimit) {
    nlohmann::json j = {{"key", "KEY-ABC"}, {"status", "active"}, {"seat_limit", nullptr}};

    auto license = parse_license(j);

    EXPECT_FALSE(license.seat_limit().has_value());
}

TEST(JsonLicenseTest, RejectsMalformedDatesInsteadOfTreatingThemAsPerpetual) {
    EXPECT_THROW(
        (void)parse_license({{"key", "KEY"}, {"status", "active"}, {"starts_at", "invalid"}}),
        std::invalid_argument);
    EXPECT_THROW(
        (void)parse_license({{"key", "KEY"}, {"status", "active"}, {"expires_at", "invalid"}}),
        std::invalid_argument);
}

// ==================== Activation Parsing Tests ====================

TEST(JsonActivationTest, ParseFullActivation) {
    nlohmann::json j = {{"id", 42},
                        {"device_id", "device-001"},
                        {"device_name", "My MacBook"},
                        {"license_key", "KEY-123"},
                        {"activated_at", "2026-01-19T12:00:00Z"},
                        {"deactivated_at", nullptr},
                        {"ip_address", "192.168.1.1"},
                        {"metadata", {{"os", "macos"}}}};

    auto activation = parse_activation(j);

    EXPECT_EQ(activation.id(), "42");
    EXPECT_EQ(activation.device_id(), "device-001");
    EXPECT_EQ(activation.device_name(), "My MacBook");
    EXPECT_EQ(activation.license_key(), "KEY-123");
    EXPECT_EQ(activation.ip_address(), "192.168.1.1");
    EXPECT_TRUE(activation.is_active());
    EXPECT_EQ(activation.metadata().at("os"), "macos");
}

TEST(JsonActivationTest, ParseDeactivatedActivation) {
    nlohmann::json j = {{"id", 42},
                        {"device_id", "device-001"},
                        {"license_key", "KEY-123"},
                        {"activated_at", "2026-01-19T12:00:00Z"},
                        {"deactivated_at", "2026-01-20T12:00:00Z"},
                        {"ip_address", "192.168.1.1"},
                        {"metadata", {}}};

    auto activation = parse_activation(j);

    EXPECT_FALSE(activation.is_active());
    EXPECT_TRUE(activation.deactivated_at().has_value());
}

TEST(JsonActivationTest, ParseFingerprintFieldAsDeviceId) {
    nlohmann::json j = {{"id", 7},
                        {"fingerprint", "fp-123"},
                        {"license_key", "KEY-123"},
                        {"activated_at", "2026-01-19T12:00:00Z"}};

    auto activation = parse_activation(j);

    EXPECT_EQ(activation.device_id(), "fp-123");
    EXPECT_EQ(activation.fingerprint(), "fp-123");
}

TEST(JsonActivationTest, ParsesUuidActivationId) {
    // Production issues UUID primary keys, so `id` arrives as a string. Parsing it as a
    // number left the id empty and made every activate() call fail the identity check.
    nlohmann::json j = {{"id", "9d063849-d144-49a5-bf91-2af06e700421"},
                        {"fingerprint", "device-001"},
                        {"license_key", "KEY-123"},
                        {"activated_at", "2026-01-19T12:00:00Z"}};

    auto activation = parse_activation(j);

    EXPECT_EQ(activation.id(), "9d063849-d144-49a5-bf91-2af06e700421");
    EXPECT_FALSE(activation.id().empty());
}

TEST(JsonActivationTest, RejectsMalformedLifecycleDates) {
    EXPECT_THROW((void)parse_activation({{"id", 1}, {"activated_at", "invalid"}}),
                 std::invalid_argument);
    EXPECT_THROW(
        (void)parse_activation(
            {{"id", 1}, {"activated_at", "2026-01-19T12:00:00Z"}, {"deactivated_at", "invalid"}}),
        std::invalid_argument);
    EXPECT_THROW((void)parse_deactivation({{"activation_id", 1}, {"deactivated_at", "invalid"}}),
                 std::invalid_argument);
}

// ==================== Deactivation Parsing Tests ====================

TEST(JsonDeactivationTest, ParseDeactivation) {
    nlohmann::json j = {{"activation_id", 42}, {"deactivated_at", "2026-01-20T12:00:00Z"}};

    auto deactivation = parse_deactivation(j);

    EXPECT_EQ(deactivation.activation_id, "42");
}

TEST(JsonDeactivationTest, ParsesUuidActivationId) {
    // Production issues UUID primary keys, so `activation_id` arrives as a string. Parsing
    // it as a number left the id empty and made every deactivate() call fail the
    // completeness check before the local cache was cleared.
    nlohmann::json j = {{"activation_id", "9d063849-d144-49a5-bf91-2af06e700421"},
                        {"deactivated_at", "2026-01-20T12:00:00Z"}};

    auto deactivation = parse_deactivation(j);

    EXPECT_EQ(deactivation.activation_id, "9d063849-d144-49a5-bf91-2af06e700421");
    EXPECT_FALSE(deactivation.activation_id.empty());
}

// ==================== Validation Warning Tests ====================

TEST(JsonValidationWarningTest, ParseWarning) {
    nlohmann::json j = {{"code", "expiring_soon"}, {"message", "License expires in 7 days"}};

    auto warning = parse_validation_warning(j);

    EXPECT_EQ(warning.code, "expiring_soon");
    EXPECT_EQ(warning.message, "License expires in 7 days");
}

TEST(JsonValidationWarningTest, ParseWarningsArray) {
    nlohmann::json j = nlohmann::json::array({{{"code", "warn1"}, {"message", "Warning 1"}},
                                              {{"code", "warn2"}, {"message", "Warning 2"}}});

    auto warnings = parse_validation_warnings(j);

    EXPECT_EQ(warnings.size(), static_cast<size_t>(2));
    EXPECT_EQ(warnings[0].code, "warn1");
    EXPECT_EQ(warnings[1].code, "warn2");
}

// ==================== Validation Result Tests ====================

TEST(JsonValidationResultTest, ParseValidResult) {
    nlohmann::json j = {{"valid", true},
                        {"code", "license_valid"},
                        {"message", "License is valid"},
                        {"license", {{"key", "KEY-123"}, {"status", "active"}}}};

    auto result = parse_validation_result(j);

    EXPECT_TRUE(result.valid);
    EXPECT_EQ(result.code, "license_valid");
    EXPECT_EQ(result.message, "License is valid");
    EXPECT_EQ(result.license.key(), "KEY-123");
}

TEST(JsonValidationResultTest, ParseInvalidResult) {
    nlohmann::json j = {{"valid", false},
                        {"code", "license_expired"},
                        {"message", "License has expired"},
                        {"license", {{"key", "KEY-123"}, {"status", "expired"}}}};

    auto result = parse_validation_result(j);

    EXPECT_FALSE(result.valid);
    EXPECT_EQ(result.code, "license_expired");
    EXPECT_EQ(result.license.status(), LicenseStatus::Expired);
}

TEST(JsonValidationResultTest, ParseWithWarnings) {
    nlohmann::json j = {
        {"valid", true},
        {"warnings", {{{"code", "expiring_soon"}, {"message", "Expires in 7 days"}}}},
        {"license", {{"key", "KEY-123"}, {"status", "active"}}}};

    auto result = parse_validation_result(j);

    EXPECT_TRUE(result.valid);
    EXPECT_EQ(result.warnings.size(), static_cast<size_t>(1));
    EXPECT_EQ(result.warnings[0].code, "expiring_soon");
}

TEST(JsonValidationResultTest, ParseWithActivation) {
    nlohmann::json j = {{"valid", true},
                        {"license", {{"key", "KEY-123"}, {"status", "active"}}},
                        {"activation", {{"id", 42}, {"device_id", "dev-001"}}}};

    auto result = parse_validation_result(j);

    EXPECT_TRUE(result.valid);
    EXPECT_TRUE(result.activation.has_value());
    EXPECT_EQ(result.activation->id(), "42");
}

// ==================== Offline Token Tests ====================

TEST(JsonOfflineTokenTest, ParseFullOfflineToken) {
    nlohmann::json j = {
        {"token",
         {{"schema_version", 1},
          {"license_key", "KEY-123"},
          {"product_slug", "my-app"},
          {"plan_key", "pro"},
          {"mode", "hardware_locked"},
          {"seat_limit", 5},
          {"device_id", "device-001"},
          {"iat", 1737280800},
          {"exp", 1768816800},
          {"nbf", 1737280800},
          {"license_expires_at", 1768816800},
          {"kid", "key-v1"},
          {"entitlements", {{{"key", "updates"}}, {{"key", "support"}}}},
          {"metadata", {{"plan", "pro"}}}}},
        {"signature",
         {{"algorithm", "Ed25519"}, {"key_id", "key-v1"}, {"value", "base64-signature"}}},
        {"canonical", R"({"license_key":"KEY-123"})"}};

    auto offline = parse_offline_token(j);

    EXPECT_EQ(offline.token.schema_version, 1);
    EXPECT_EQ(offline.token.license_key, "KEY-123");
    EXPECT_EQ(offline.token.product_slug, "my-app");
    EXPECT_EQ(offline.token.plan_key, "pro");
    EXPECT_EQ(offline.token.mode, "hardware_locked");
    EXPECT_TRUE(offline.token.seat_limit.has_value());
    EXPECT_EQ(offline.token.seat_limit.value(), 5);
    EXPECT_TRUE(offline.token.device_id.has_value());
    EXPECT_EQ(offline.token.device_id.value(), "device-001");
    EXPECT_EQ(offline.token.iat, 1737280800);
    EXPECT_EQ(offline.token.exp, 1768816800);
    EXPECT_EQ(offline.token.nbf, 1737280800);
    EXPECT_TRUE(offline.token.license_expires_at.has_value());
    EXPECT_EQ(offline.token.kid, "key-v1");
    EXPECT_EQ(offline.token.entitlements.size(), static_cast<size_t>(2));
    EXPECT_EQ(offline.token.entitlements[0].key, "updates");
    EXPECT_EQ(offline.token.entitlements[1].key, "support");
    EXPECT_EQ(offline.token.metadata.at("plan"), "pro");
    EXPECT_EQ(offline.signature.algorithm, "Ed25519");
    EXPECT_EQ(offline.signature.key_id, "key-v1");
    EXPECT_EQ(offline.signature.value, "base64-signature");
    EXPECT_EQ(offline.canonical, R"({"license_key":"KEY-123"})");
}

TEST(JsonOfflineTokenTest, ParseMinimalOfflineToken) {
    nlohmann::json j = {
        {"token", {{"license_key", "KEY-123"}, {"iat", 1000}, {"exp", 2000}, {"nbf", 1000}}},
        {"signature", {{"value", "sig"}}},
        {"canonical", "{}"}};

    auto offline = parse_offline_token(j);

    EXPECT_EQ(offline.token.license_key, "KEY-123");
    EXPECT_FALSE(offline.token.seat_limit.has_value());
    EXPECT_FALSE(offline.token.device_id.has_value());
}

TEST(JsonOfflineTokenTest, ParseFingerprintAsPreferredBindingField) {
    nlohmann::json j = {
        {"token",
         {{"license_key", "KEY-123"},
          {"product_slug", "my-app"},
          {"fingerprint", "fp-123"},
          {"iat", 1737280800},
          {"exp", 1737367200},
          {"nbf", 1737280800}}},
        {"signature", {{"algorithm", "Ed25519"}, {"key_id", "key-v1"}, {"value", "abc123"}}},
        {"canonical", R"({"license_key":"KEY-123"})"}};

    auto offline = parse_offline_token(j);

    ASSERT_TRUE(offline.token.fingerprint.has_value());
    ASSERT_TRUE(offline.token.device_id.has_value());
    EXPECT_EQ(*offline.token.fingerprint, "fp-123");
    EXPECT_EQ(*offline.token.device_id, "fp-123");
}

TEST(JsonOfflineTokenTest, SignedPayloadComparisonBindsEntitlementMetadataAndSchema) {
    nlohmann::json signed_payload = {
        {"schema_version", 1},
        {"license_key", "KEY-123"},
        {"product_slug", "my-app"},
        {"plan_key", "pro"},
        {"mode", "hardware_locked"},
        {"fingerprint", "fp-12345"},
        {"iat", 1737280800},
        {"exp", 1737367200},
        {"nbf", 1737280800},
        {"kid", "key-v1"},
        {"entitlements",
         nlohmann::json::array(
             {{{"key", "updates"}, {"expires_at", nullptr}, {"metadata", {{"tier", "gold"}}}}})},
        {"metadata", {{"customer", "acme"}}}};

    auto token = parse_offline_token_payload(signed_payload);
    EXPECT_TRUE(offline_token_payload_matches_json(token, signed_payload));

    token.entitlements[0].metadata["tier"] = "admin";
    EXPECT_FALSE(offline_token_payload_matches_json(token, signed_payload));

    token = parse_offline_token_payload(signed_payload);
    signed_payload["unsigned_authority"] = true;
    EXPECT_FALSE(offline_token_payload_matches_json(token, signed_payload));
}

// ==================== Machine File Tests ====================

TEST(JsonMachineFileTest, ParseMachineFileResponse) {
    nlohmann::json j;
    j["data"]["type"] = "machine-files";
    j["data"]["attributes"]["certificate"] =
        "-----BEGIN MACHINE FILE-----\nabc\n-----END MACHINE FILE-----";
    j["data"]["attributes"]["algorithm"] = "aes-256-gcm+ed25519";
    j["data"]["attributes"]["ttl"] = 2592000;
    j["data"]["attributes"]["issued"] = "2026-03-25T10:00:00Z";
    j["data"]["attributes"]["expiry"] = "2026-04-24T10:00:00Z";
    j["data"]["relationships"]["license"]["data"]["type"] = "licenses";
    j["data"]["relationships"]["license"]["data"]["id"] = "KEY-123";
    j["data"]["relationships"]["machine"]["data"]["type"] = "machines";
    j["data"]["relationships"]["machine"]["data"]["id"] = "fp-123";

    auto machine_file = parse_machine_file(j);

    EXPECT_EQ(machine_file.license_key, "KEY-123");
    EXPECT_EQ(machine_file.fingerprint, "fp-123");
    EXPECT_EQ(machine_file.algorithm, "aes-256-gcm+ed25519");
    EXPECT_EQ(machine_file.ttl, 2592000);
    EXPECT_TRUE(machine_file.issued_at.has_value());
    EXPECT_TRUE(machine_file.expires_at.has_value());
}

TEST(JsonMachineFileTest, ParseMachineFilePayloadWithLicense) {
    nlohmann::json j = {
        {"meta",
         {{"schema_version", 2},
          {"issued", "2026-03-25T10:00:00Z"},
          {"iat", 1742896800},
          {"expiry", "2026-04-24T10:00:00Z"},
          {"exp", 1745488800},
          {"nbf", 1742896800},
          {"ttl", 2592000},
          {"grace_period", 259200},
          {"lic", "KEY-123"},
          {"license_exp", 1760000000},
          {"kid", "kid-v1"},
          {"sdk_version", "cpp-0.6.0"}}},
        {"data",
         {{"type", "machines"},
          {"id", "42"},
          {"attributes",
           {{"fingerprint", "fp-123"},
            {"fingerprint_components",
             {{"schema_version", "1"}, {"platform", "macos"}, {"platform_uuid", "ABC-123"}}},
            {"name", "Studio Mac"},
            {"platform", "darwin"},
            {"created", "2026-03-24T10:00:00Z"},
            {"metadata", {{"device_name", "Studio Mac"}}}}}}},
        {"included", nlohmann::json::array({{{"type", "licenses"},
                                             {"id", "KEY-123"},
                                             {"attributes",
                                              {{"key", "KEY-123"},
                                               {"status", "active"},
                                               {"mode", "hardware_locked"},
                                               {"plan_key", "pro"},
                                               {"product_slug", "my-app"},
                                               {"entitlements", {{{"key", "pro_features"}}}}}}}})}};

    auto payload = parse_machine_file_payload(j);

    EXPECT_EQ(payload.schema_version, 2);
    EXPECT_EQ(payload.license_key, "KEY-123");
    EXPECT_EQ(payload.key_id, "kid-v1");
    EXPECT_EQ(payload.fingerprint, "fp-123");
    EXPECT_EQ(payload.fingerprint_components.at("platform_uuid"), "ABC-123");
    EXPECT_EQ(payload.device_name, "Studio Mac");
    ASSERT_TRUE(payload.license.has_value());
    EXPECT_EQ(payload.license->key(), "KEY-123");
    EXPECT_EQ(payload.license->plan_key(), "pro");
}

TEST(JsonMachineFileTest, ParseMachineFilePayloadWithNullableOptionalFields) {
    nlohmann::json j = {
        {"meta",
         {{"schema_version", 2},
          {"issued", "2026-03-25T10:00:00Z"},
          {"iat", 1742896800},
          {"expiry", "2026-04-24T10:00:00Z"},
          {"exp", 1745488800},
          {"nbf", 1742896800},
          {"ttl", 2592000},
          {"grace_period", 259200},
          {"lic", "KEY-123"},
          {"license_exp", nullptr},
          {"kid", "kid-v1"},
          {"sdk_version", nullptr}}},
        {"data",
         {{"type", "machines"},
          {"id", "42"},
          {"attributes",
           {{"fingerprint", "fp-123"},
            {"name", nullptr},
            {"platform", nullptr},
            {"created", "2026-03-24T10:00:00Z"},
            {"metadata",
             {{"device_name", "Studio Mac"}, {"created_during_grace_period", false}}}}}}},
        {"included", nlohmann::json::array({{{"type", "licenses"},
                                             {"id", "KEY-123"},
                                             {"attributes",
                                              {{"key", "KEY-123"},
                                               {"status", "active"},
                                               {"mode", "hardware_locked"},
                                               {"plan_key", "pro"},
                                               {"product_slug", "my-app"},
                                               {"starts_at", nullptr},
                                               {"ends_at", nullptr},
                                               {"entitlements", {{{"key", "updates"}}}},
                                               {"metadata", {{"issued_manually", true}}}}}}})}};

    auto payload = parse_machine_file_payload(j);

    EXPECT_EQ(payload.license_key, "KEY-123");
    EXPECT_EQ(payload.fingerprint, "fp-123");
    EXPECT_TRUE(payload.device_name.empty());
    EXPECT_TRUE(payload.platform.empty());
    ASSERT_TRUE(payload.license.has_value());
    EXPECT_EQ(payload.license->key(), "KEY-123");
    EXPECT_EQ(payload.license->plan_key(), "pro");
}

// ==================== Release Tests ====================

TEST(JsonReleaseTest, ParseFullRelease) {
    nlohmann::json j = {{"version", "1.2.3"},
                        {"channel", "stable"},
                        {"platform", "macos"},
                        {"product_slug", "my-app"},
                        {"published_at", "2026-01-15T00:00:00Z"}};

    auto release = parse_release(j);

    EXPECT_EQ(release.version, "1.2.3");
    EXPECT_EQ(release.channel, "stable");
    EXPECT_EQ(release.platform, "macos");
    EXPECT_EQ(release.product_slug, "my-app");
    EXPECT_TRUE(release.published_at.has_value());
}

TEST(JsonReleaseTest, ParseReleasesListWrapped) {
    nlohmann::json j = {{"object", "list"},
                        {"data",
                         {{{"version", "1.0.0"}, {"channel", "stable"}},
                          {{"version", "0.9.0"}, {"channel", "beta"}}}}};

    auto releases = parse_releases(j);

    EXPECT_EQ(releases.size(), static_cast<size_t>(2));
    EXPECT_EQ(releases[0].version, "1.0.0");
    EXPECT_EQ(releases[1].version, "0.9.0");
}

TEST(JsonReleaseTest, ParseReleasesListRaw) {
    nlohmann::json j = nlohmann::json::array({{{"version", "1.0.0"}, {"channel", "stable"}},
                                              {{"version", "0.9.0"}, {"channel", "beta"}}});

    auto releases = parse_releases(j);

    EXPECT_EQ(releases.size(), static_cast<size_t>(2));
    EXPECT_EQ(releases[0].version, "1.0.0");
    EXPECT_EQ(releases[1].version, "0.9.0");
}

// ==================== Download Token Tests ====================

TEST(JsonDownloadTokenTest, ParseToken) {
    nlohmann::json j = {{"token", "token-abc"}, {"expires_at", "2026-01-20T12:00:00Z"}};

    auto token = parse_download_token(j);

    EXPECT_EQ(token.token, "token-abc");
    EXPECT_TRUE(token.expires_at.has_value());
}

// ==================== Signing Key Tests ====================

TEST(JsonSigningKeyTest, ParseSigningKey) {
    nlohmann::json j = {{"key_id", "key-v1"}, {"public_key", "base64-encoded-key"}};

    auto key = parse_signing_key(j);

    EXPECT_EQ(key, "base64-encoded-key");
}

// ==================== Error Response Tests ====================

TEST(JsonErrorResponseTest, ParseError) {
    nlohmann::json j = {
        {"error", {{"code", "license_not_found"}, {"message", "License not found"}}}};

    auto err = parse_error_response(j);

    EXPECT_EQ(err.code, "license_not_found");
    EXPECT_EQ(err.message, "License not found");
}

TEST(JsonErrorResponseTest, ParseMachineFileErrorsArray) {
    nlohmann::json j = {{"errors", nlohmann::json::array({{{"code", "DEVICE_NOT_ACTIVATED"},
                                                           {"title", "Device not activated"},
                                                           {"detail", "Activate first"}}})}};

    auto err = parse_error_response(j);

    EXPECT_EQ(err.code, "DEVICE_NOT_ACTIVATED");
    EXPECT_EQ(err.message, "Activate first");
}

TEST(JsonErrorCodeMappingTest, ErrorCodeToErrorCode) {
    EXPECT_EQ(error_code_to_error_code("license_not_found"), ErrorCode::LicenseNotFound);
    EXPECT_EQ(error_code_to_error_code("license_expired"), ErrorCode::LicenseExpired);
    EXPECT_EQ(error_code_to_error_code("seat_limit_exceeded"), ErrorCode::SeatLimitExceeded);
    EXPECT_EQ(error_code_to_error_code("activation_not_found"), ErrorCode::ActivationNotFound);
    EXPECT_EQ(error_code_to_error_code("device_already_activated"),
              ErrorCode::DeviceAlreadyActivated);
    EXPECT_EQ(error_code_to_error_code("product_not_found"), ErrorCode::ProductNotFound);
    EXPECT_EQ(error_code_to_error_code("release_not_found"), ErrorCode::ReleaseNotFound);
    EXPECT_EQ(error_code_to_error_code("missing_parameter"), ErrorCode::MissingParameter);
    EXPECT_EQ(error_code_to_error_code("invalid_parameter"), ErrorCode::InvalidParameter);
    EXPECT_EQ(error_code_to_error_code("invalid_license_key"), ErrorCode::InvalidLicenseKey);
    EXPECT_EQ(error_code_to_error_code("unauthorized"), ErrorCode::AuthenticationFailed);
    EXPECT_EQ(error_code_to_error_code("signing_not_configured"), ErrorCode::SigningNotConfigured);
    EXPECT_EQ(error_code_to_error_code("unknown_code"), ErrorCode::Unknown);
}

// The codes the server actually sends (license_seat's LicenseValidator reasons
// and API error handlers). The license_* spellings above are never sent.
TEST(JsonErrorCodeMappingTest, ServerSentCodesMapToTheirErrorCode) {
    EXPECT_EQ(error_code_to_error_code("expired"), ErrorCode::LicenseExpired);
    EXPECT_EQ(error_code_to_error_code("revoked"), ErrorCode::LicenseRevoked);
    EXPECT_EQ(error_code_to_error_code("suspended"), ErrorCode::LicenseSuspended);
    EXPECT_EQ(error_code_to_error_code("not_active"), ErrorCode::LicenseNotActive);
    EXPECT_EQ(error_code_to_error_code("not_started"), ErrorCode::LicenseNotStarted);
    EXPECT_EQ(error_code_to_error_code("license_not_started"), ErrorCode::LicenseNotStarted);
    EXPECT_EQ(error_code_to_error_code("device_not_activated"), ErrorCode::DeviceNotActivated);
    EXPECT_EQ(error_code_to_error_code("parameter_missing"), ErrorCode::MissingParameter);
    EXPECT_EQ(error_code_to_error_code("missing_scope"), ErrorCode::PermissionDenied);
}

// ==================== Request Body Builder Tests ====================

TEST(JsonRequestBuilderTest, BuildValidateRequest) {
    auto body = build_validate_request("device-001");

    EXPECT_EQ(body["fingerprint"], "device-001");
    EXPECT_EQ(body["device_id"], "device-001");
}

TEST(JsonRequestBuilderTest, BuildValidateRequestEmpty) {
    auto body = build_validate_request("");

    EXPECT_FALSE(body.contains("device_id"));
}

TEST(JsonRequestBuilderTest, BuildActivateRequest) {
    Metadata meta{{"os", "macos"}};
    auto body = build_activate_request("device-001", "My MacBook", meta);

    EXPECT_EQ(body["fingerprint"], "device-001");
    EXPECT_EQ(body["device_id"], "device-001");
    EXPECT_EQ(body["device_name"], "My MacBook");
    EXPECT_EQ(body["metadata"]["os"], "macos");
}

TEST(JsonRequestBuilderTest, BuildActivateRequestMinimal) {
    Metadata meta;
    auto body = build_activate_request("device-001", "", meta);

    EXPECT_EQ(body["fingerprint"], "device-001");
    EXPECT_EQ(body["device_id"], "device-001");
    EXPECT_FALSE(body.contains("device_name"));
    EXPECT_FALSE(body.contains("metadata"));
}

TEST(JsonRequestBuilderTest, BuildDeactivateRequest) {
    auto body = build_deactivate_request("device-001");

    EXPECT_EQ(body["fingerprint"], "device-001");
    EXPECT_EQ(body["device_id"], "device-001");
}

TEST(JsonRequestBuilderTest, BuildOfflineTokenRequest) {
    auto body = build_offline_token_request("device-001", 30);

    EXPECT_EQ(body["fingerprint"], "device-001");
    EXPECT_EQ(body["device_id"], "device-001");
    EXPECT_EQ(body["ttl_days"], 30);
}

TEST(JsonRequestBuilderTest, BuildOfflineTokenRequestMinimal) {
    auto body = build_offline_token_request("", 0);

    EXPECT_FALSE(body.contains("device_id"));
    EXPECT_FALSE(body.contains("ttl_days"));
}

TEST(JsonRequestBuilderTest, BuildDownloadTokenRequest) {
    auto body = build_download_token_request("KEY-123", "macos");

    EXPECT_EQ(body["license_key"], "KEY-123");
    EXPECT_EQ(body["platform"], "macos");
}

TEST(JsonRequestBuilderTest, BuildDownloadTokenRequestMinimal) {
    auto body = build_download_token_request("KEY-123", "");

    EXPECT_EQ(body["license_key"], "KEY-123");
    EXPECT_FALSE(body.contains("platform"));
}

TEST(JsonRequestBuilderTest, BuildMachineFileRequest) {
    auto body = build_machine_file_request("fp-123", 45);

    EXPECT_EQ(body["fingerprint"], "fp-123");
    EXPECT_EQ(body["device_id"], "fp-123");
    EXPECT_EQ(body["ttl"], 45);
    ASSERT_TRUE(body["include"].is_array());
    EXPECT_EQ(body["include"].size(), static_cast<size_t>(1));
    EXPECT_EQ(body["include"][0], "license");
}

TEST(JsonRequestBuilderTest, BuildMachineFileRequestWithFingerprintComponents) {
    Metadata fingerprint_components{
        {"schema_version", "1"}, {"platform", "linux"}, {"machine_id", "machine-123"}};

    auto body = build_machine_file_request("fp-123", 45, fingerprint_components);

    ASSERT_TRUE(body.contains("fingerprint_components"));
    EXPECT_EQ(body["fingerprint_components"]["schema_version"], "1");
    EXPECT_EQ(body["fingerprint_components"]["platform"], "linux");
    EXPECT_EQ(body["fingerprint_components"]["machine_id"], "machine-123");
}

} // namespace
} // namespace json
} // namespace licenseseat
