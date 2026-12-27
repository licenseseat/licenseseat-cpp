#pragma once

/**
 * @file licenseseat.hpp
 * @brief LicenseSeat C++ SDK
 *
 * A minimal-dependency C++ SDK for the LicenseSeat licensing API.
 * Designed for constrained environments like VST plugins, game engines, etc.
 */

#include <any>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace licenseseat {

/// Library version
constexpr const char* VERSION = "0.9.0";

/// Metadata type used throughout the SDK
using Metadata = std::map<std::string, std::string>;

/// Error codes returned by SDK operations (matches API reason_codes)
enum class ErrorCode {
    Success = 0,

    // Network errors
    NetworkError,
    ConnectionTimeout,
    SSLError,

    // License errors
    InvalidLicenseKey,
    LicenseNotFound,
    LicenseExpired,
    LicenseRevoked,
    LicenseSuspended,
    LicenseNotActive,
    LicenseNotStarted,

    // Activation errors
    SeatLimitExceeded,
    ActivationNotFound,
    DeviceAlreadyActivated,
    DeviceNotActivated,

    // Product errors
    ProductNotFound,
    ReleaseNotFound,

    // Authentication/Authorization
    AuthenticationFailed,
    PermissionDenied,

    // Request errors
    MissingParameter,
    InvalidParameter,
    ValidationFailed,

    // Server errors
    ServerError,
    FeatureNotConfigured,
    SigningNotConfigured,

    // Parse errors
    ParseError,
    InvalidSignature,
    DecryptionFailed,
    TokenExpired,
    TokenNotYetValid,
    FingerprintMismatch,

    // File errors
    FileError,
    FileNotFound,

    Unknown
};

/// Convert error code to string
[[nodiscard]] constexpr const char* error_code_to_string(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Success:
            return "Success";
        case ErrorCode::NetworkError:
            return "Network error";
        case ErrorCode::ConnectionTimeout:
            return "Connection timeout";
        case ErrorCode::SSLError:
            return "SSL/TLS error";
        case ErrorCode::InvalidLicenseKey:
            return "Invalid license key";
        case ErrorCode::LicenseNotFound:
            return "License not found";
        case ErrorCode::LicenseExpired:
            return "License expired";
        case ErrorCode::LicenseRevoked:
            return "License revoked";
        case ErrorCode::LicenseSuspended:
            return "License suspended";
        case ErrorCode::LicenseNotActive:
            return "License not active";
        case ErrorCode::LicenseNotStarted:
            return "License has not started yet";
        case ErrorCode::SeatLimitExceeded:
            return "Seat limit exceeded";
        case ErrorCode::ActivationNotFound:
            return "Activation not found";
        case ErrorCode::DeviceAlreadyActivated:
            return "Device already activated";
        case ErrorCode::DeviceNotActivated:
            return "Device not activated";
        case ErrorCode::ProductNotFound:
            return "Product not found";
        case ErrorCode::ReleaseNotFound:
            return "Release not found";
        case ErrorCode::AuthenticationFailed:
            return "Authentication failed";
        case ErrorCode::PermissionDenied:
            return "Permission denied";
        case ErrorCode::MissingParameter:
            return "Missing required parameter";
        case ErrorCode::InvalidParameter:
            return "Invalid parameter";
        case ErrorCode::ValidationFailed:
            return "Validation failed";
        case ErrorCode::ServerError:
            return "Server error";
        case ErrorCode::FeatureNotConfigured:
            return "Feature not configured";
        case ErrorCode::SigningNotConfigured:
            return "Signing not configured";
        case ErrorCode::ParseError:
            return "Parse error";
        case ErrorCode::InvalidSignature:
            return "Invalid signature";
        case ErrorCode::DecryptionFailed:
            return "Decryption failed";
        case ErrorCode::TokenExpired:
            return "Token expired";
        case ErrorCode::TokenNotYetValid:
            return "Token not yet valid";
        case ErrorCode::FingerprintMismatch:
            return "Fingerprint mismatch";
        case ErrorCode::FileError:
            return "File error";
        case ErrorCode::FileNotFound:
            return "File not found";
        case ErrorCode::Unknown:
            return "Unknown error";
    }
    return "Unknown error";
}

/// License status as returned by the API
enum class LicenseStatus {
    Active,
    Expired,
    Revoked,
    Suspended,
    Pending, // Not yet started
    Unknown
};

/// Client status (overall SDK state)
enum class ClientStatus {
    Active,         // Online validated license
    OfflineValid,   // Offline verified license
    OfflineInvalid, // Offline validation failed
    Inactive,       // No license / not activated
    Invalid,        // Validation failed (online)
    Pending         // Validation in progress
};

/// Convert client status to string
[[nodiscard]] constexpr const char* client_status_to_string(ClientStatus status) noexcept {
    switch (status) {
        case ClientStatus::Active:
            return "active";
        case ClientStatus::OfflineValid:
            return "offline_valid";
        case ClientStatus::OfflineInvalid:
            return "offline_invalid";
        case ClientStatus::Inactive:
            return "inactive";
        case ClientStatus::Invalid:
            return "invalid";
        case ClientStatus::Pending:
            return "pending";
    }
    return "unknown";
}

/// Convert license status to string
[[nodiscard]] constexpr const char* license_status_to_string(LicenseStatus status) noexcept {
    switch (status) {
        case LicenseStatus::Active:
            return "active";
        case LicenseStatus::Expired:
            return "expired";
        case LicenseStatus::Revoked:
            return "revoked";
        case LicenseStatus::Suspended:
            return "suspended";
        case LicenseStatus::Pending:
            return "pending";
        case LicenseStatus::Unknown:
            return "unknown";
    }
    return "unknown";
}

/// Parse license status from API string
[[nodiscard]] inline LicenseStatus license_status_from_string(const std::string& str) noexcept {
    if (str == "active")
        return LicenseStatus::Active;
    if (str == "expired")
        return LicenseStatus::Expired;
    if (str == "revoked")
        return LicenseStatus::Revoked;
    if (str == "suspended")
        return LicenseStatus::Suspended;
    if (str == "pending")
        return LicenseStatus::Pending;
    return LicenseStatus::Unknown;
}

/// License mode (how the license is enforced)
enum class LicenseMode {
    HardwareLocked, // Tied to specific devices
    Floating,       // Concurrent usage limited
    Named,          // Tied to named users
    Unknown
};

/// Convert license mode to string
[[nodiscard]] constexpr const char* license_mode_to_string(LicenseMode mode) noexcept {
    switch (mode) {
        case LicenseMode::HardwareLocked:
            return "hardware_locked";
        case LicenseMode::Floating:
            return "floating";
        case LicenseMode::Named:
            return "named";
        case LicenseMode::Unknown:
            return "unknown";
    }
    return "unknown";
}

/// Parse license mode from API string
[[nodiscard]] inline LicenseMode license_mode_from_string(const std::string& str) noexcept {
    if (str == "hardware_locked")
        return LicenseMode::HardwareLocked;
    if (str == "floating")
        return LicenseMode::Floating;
    if (str == "named")
        return LicenseMode::Named;
    return LicenseMode::Unknown;
}

/**
 * @brief Result type for operations that can fail
 * @tparam T The success value type
 */
template <typename T> class Result {
  public:
    /// Construct a success result
    static Result ok(T value) {
        Result r;
        r.value_ = std::move(value);
        r.error_ = ErrorCode::Success;
        return r;
    }

    /// Construct an error result
    static Result error(ErrorCode code, std::string message = "") {
        Result r;
        r.error_ = code;
        r.error_message_ = std::move(message);
        return r;
    }

    /// Check if the result is successful
    [[nodiscard]] bool is_ok() const noexcept { return error_ == ErrorCode::Success; }

    /// Check if the result is an error
    [[nodiscard]] bool is_error() const noexcept { return error_ != ErrorCode::Success; }

    /// Get the value. Throws std::bad_optional_access if this is an error.
    [[nodiscard]] const T& value() const& { return value_.value(); }
    [[nodiscard]] T& value() & { return value_.value(); }
    [[nodiscard]] T&& value() && { return std::move(value_).value(); }

    /// Get the error code
    [[nodiscard]] ErrorCode error_code() const noexcept { return error_; }

    /// Get the error message
    [[nodiscard]] const std::string& error_message() const noexcept { return error_message_; }

  private:
    Result() = default;
    std::optional<T> value_;
    ErrorCode error_ = ErrorCode::Unknown;
    std::string error_message_;
};

/// Specialization for void results
template <> class Result<void> {
  public:
    static Result ok() {
        Result r;
        r.error_ = ErrorCode::Success;
        return r;
    }

    static Result error(ErrorCode code, std::string message = "") {
        Result r;
        r.error_ = code;
        r.error_message_ = std::move(message);
        return r;
    }

    [[nodiscard]] bool is_ok() const noexcept { return error_ == ErrorCode::Success; }
    [[nodiscard]] bool is_error() const noexcept { return error_ != ErrorCode::Success; }
    [[nodiscard]] ErrorCode error_code() const noexcept { return error_; }
    [[nodiscard]] const std::string& error_message() const noexcept { return error_message_; }

  private:
    Result() = default;
    ErrorCode error_ = ErrorCode::Unknown;
    std::string error_message_;
};

/// Timestamp type used throughout the SDK
using Timestamp = std::chrono::system_clock::time_point;

/**
 * @brief Product information nested in license responses
 */
struct Product {
    std::string slug;
    std::string name;
};

/**
 * @brief Represents an entitlement attached to a license
 */
struct Entitlement {
    std::string key;                     // Feature/entitlement key (e.g., "updates")
    std::optional<Timestamp> expires_at; // Optional per-entitlement expiry
    Metadata metadata;                   // Per-entitlement metadata
    std::optional<std::string> minimum_version = std::nullopt; // Inclusive updates floor
    std::optional<std::string> below_version = std::nullopt;   // Exclusive updates ceiling
};

/**
 * @brief Represents a software license from the API
 *
 * Contains all license information as returned by the LicenseSeat API,
 * including status, dates, seat limits, and metadata.
 */
class License {
  public:
    License() = default;

    /// Full constructor with all fields
    License(std::string key, LicenseStatus status, LicenseMode mode, std::string plan_key,
            std::optional<int> seat_limit, int active_seats, std::optional<Timestamp> starts_at,
            std::optional<Timestamp> expires_at, std::vector<Entitlement> active_entitlements,
            Metadata metadata, Product product)
        : key_(std::move(key)), status_(status), mode_(mode), plan_key_(std::move(plan_key)),
          seat_limit_(seat_limit), active_seats_(active_seats), starts_at_(starts_at),
          expires_at_(expires_at), active_entitlements_(std::move(active_entitlements)),
          metadata_(std::move(metadata)), product_(std::move(product)) {}

    /// Get the license key
    [[nodiscard]] const std::string& key() const noexcept { return key_; }

    /// Get the license status
    [[nodiscard]] LicenseStatus status() const noexcept { return status_; }

    /// Get the license mode
    [[nodiscard]] LicenseMode mode() const noexcept { return mode_; }

    /// Get the plan key (e.g., "pro-annual", "starter-monthly")
    [[nodiscard]] const std::string& plan_key() const noexcept { return plan_key_; }

    /// Get the maximum number of concurrent activations allowed (nullopt = unlimited)
    [[nodiscard]] std::optional<int> seat_limit() const noexcept { return seat_limit_; }

    /// Get the current number of active seats
    [[nodiscard]] int active_seats() const noexcept { return active_seats_; }

    /// Get the license start date (when it becomes valid)
    [[nodiscard]] const std::optional<Timestamp>& starts_at() const noexcept { return starts_at_; }

    /// Get the license expiry date
    [[nodiscard]] const std::optional<Timestamp>& expires_at() const noexcept {
        return expires_at_;
    }

    /// Get active entitlements for this license
    [[nodiscard]] const std::vector<Entitlement>& active_entitlements() const noexcept {
        return active_entitlements_;
    }

    /// Get custom metadata associated with the license
    [[nodiscard]] const Metadata& metadata() const noexcept { return metadata_; }

    /// Get the product this license belongs to
    [[nodiscard]] const Product& product() const noexcept { return product_; }

    /// Check if the license is currently valid (active and not expired)
    [[nodiscard]] bool is_valid() const noexcept {
        if (status_ != LicenseStatus::Active) {
            return false;
        }
        auto now = std::chrono::system_clock::now();
        if (starts_at_.has_value() && now < *starts_at_) {
            return false;
        }
        if (expires_at_.has_value() && now >= *expires_at_) {
            return false;
        }
        return true;
    }

    /// Check if the license has expired
    [[nodiscard]] bool is_expired() const noexcept {
        if (!expires_at_.has_value()) {
            return false;
        }
        return std::chrono::system_clock::now() >= *expires_at_;
    }

    /// Check if the license has started (is past its start date)
    [[nodiscard]] bool has_started() const noexcept {
        if (!starts_at_.has_value()) {
            return true;
        }
        return std::chrono::system_clock::now() >= *starts_at_;
    }

    /// Check if there are seats available for activation
    [[nodiscard]] bool has_available_seats() const noexcept {
        if (!seat_limit_.has_value() || *seat_limit_ <= 0) {
            return true; // Unlimited seats
        }
        return active_seats_ < *seat_limit_;
    }

    /// Get remaining seat count (-1 if unlimited)
    [[nodiscard]] int remaining_seats() const noexcept {
        if (!seat_limit_.has_value() || *seat_limit_ <= 0) {
            return -1; // Unlimited
        }
        return *seat_limit_ - active_seats_;
    }

  private:
    std::string key_;
    LicenseStatus status_ = LicenseStatus::Unknown;
    LicenseMode mode_ = LicenseMode::Unknown;
    std::string plan_key_;
    std::optional<int> seat_limit_;
    int active_seats_ = 0;
    std::optional<Timestamp> starts_at_;
    std::optional<Timestamp> expires_at_;
    std::vector<Entitlement> active_entitlements_;
    Metadata metadata_;
    Product product_;
};

/**
 * @brief Represents a device activation
 *
 * Contains information about a specific device activation for a license.
 */
class Activation {
  public:
    Activation() = default;

    Activation(std::string id, std::string device_id, std::string device_name,
               std::string license_key, Timestamp activated_at,
               std::optional<Timestamp> deactivated_at, std::string ip_address,
               Metadata metadata)
        : id_(std::move(id)), device_id_(std::move(device_id)), device_name_(std::move(device_name)),
          license_key_(std::move(license_key)), activated_at_(activated_at),
          deactivated_at_(deactivated_at), ip_address_(std::move(ip_address)),
          metadata_(std::move(metadata)) {}

    /// Get the activation ID.
    /// The server issues UUIDs, so this is an opaque string — never assume it is numeric.
    [[nodiscard]] const std::string& id() const noexcept { return id_; }

    /// Get the device ID
    [[nodiscard]] const std::string& device_id() const noexcept { return device_id_; }

    /// Preferred alias for the canonical device fingerprint.
    [[nodiscard]] const std::string& fingerprint() const noexcept { return device_id_; }

    /// Get the device name
    [[nodiscard]] const std::string& device_name() const noexcept { return device_name_; }

    /// Get the associated license key
    [[nodiscard]] const std::string& license_key() const noexcept { return license_key_; }

    /// Get the activation timestamp
    [[nodiscard]] const Timestamp& activated_at() const noexcept { return activated_at_; }

    /// Get the deactivation timestamp (if deactivated)
    [[nodiscard]] const std::optional<Timestamp>& deactivated_at() const noexcept {
        return deactivated_at_;
    }

    /// Get the IP address used during activation
    [[nodiscard]] const std::string& ip_address() const noexcept { return ip_address_; }

    /// Get custom metadata
    [[nodiscard]] const Metadata& metadata() const noexcept { return metadata_; }

    /// Check if this activation is currently active
    [[nodiscard]] bool is_active() const noexcept { return !deactivated_at_.has_value(); }

  private:
    std::string id_;
    std::string device_id_;
    std::string device_name_;
    std::string license_key_;
    Timestamp activated_at_;
    std::optional<Timestamp> deactivated_at_;
    std::string ip_address_;
    Metadata metadata_;
};

/**
 * @brief Token payload for offline license verification
 */
struct OfflineTokenPayload {
    int schema_version = 1;
    std::string license_key;
    std::string product_slug;
    std::string plan_key;
    std::string mode; // "hardware_locked", "floating", etc.
    std::optional<int> seat_limit;
    std::optional<std::string> fingerprint;    // Preferred field name
    std::optional<std::string> device_id;      // Required for hardware_locked mode
    int64_t iat = 0;                           // Issued at (Unix timestamp)
    int64_t exp = 0;                           // Token expires at (Unix timestamp)
    int64_t nbf = 0;                           // Not before (Unix timestamp)
    std::optional<int64_t> license_expires_at; // License expiry (Unix timestamp)
    std::string kid;                           // Key ID for signature verification
    std::vector<Entitlement> entitlements;
    Metadata metadata;
};

/**
 * @brief Signature block for offline token
 */
struct OfflineTokenSignature {
    std::string algorithm = "Ed25519";
    std::string key_id;
    std::string value; // Base64-encoded signature
};

/**
 * @brief Represents an offline token for air-gapped license validation
 *
 * Used for offline license validation. The token is signed with Ed25519
 * and can be verified without contacting the server.
 */
struct OfflineToken {
    OfflineTokenPayload token;
    OfflineTokenSignature signature;
    std::string canonical;          // Exact JSON string that was signed
    std::string visible_token_json; // Exact typed token object received from the API

    /// Check if the offline token has expired
    [[nodiscard]] bool is_expired() const noexcept {
        auto now = std::chrono::system_clock::now();
        auto exp_time = std::chrono::system_clock::from_time_t(token.exp);
        return now >= exp_time;
    }

    /// Check if the token is not yet valid (before nbf)
    [[nodiscard]] bool is_not_yet_valid() const noexcept {
        auto now = std::chrono::system_clock::now();
        auto nbf_time = std::chrono::system_clock::from_time_t(token.nbf);
        return now < nbf_time;
    }

    /// Check if the underlying license has expired
    [[nodiscard]] bool is_license_expired() const noexcept {
        if (!token.license_expires_at.has_value()) {
            return false; // No expiry means never expires
        }
        auto now = std::chrono::system_clock::now();
        auto exp_time = std::chrono::system_clock::from_time_t(*token.license_expires_at);
        return now >= exp_time;
    }

    /// Check if a specific entitlement is present and not expired
    [[nodiscard]] bool has_entitlement(const std::string& entitlement_key) const noexcept {
        auto now = std::chrono::system_clock::now();
        for (const auto& ent : token.entitlements) {
            if (ent.key == entitlement_key) {
                if (!ent.expires_at.has_value()) {
                    return true;
                }
                return now < *ent.expires_at;
            }
        }
        return false;
    }
};

/**
 * @brief Machine file returned by the API for offline validation
 *
 * The certificate is a PEM-like encoded container that is signed and encrypted.
 */
struct MachineFile {
    std::string certificate;
    std::string algorithm = "aes-256-gcm+ed25519";
    int64_t ttl = 0; // Seconds
    std::optional<Timestamp> issued_at;
    std::optional<Timestamp> expires_at;
    std::string license_key;
    std::string fingerprint;
};

/**
 * @brief Decrypted machine-file payload used for offline validation
 */
struct MachineFilePayload {
    int schema_version = 0;
    std::string issued;
    int64_t iat = 0;
    std::string expiry;
    int64_t exp = 0;
    int64_t nbf = 0;
    int64_t ttl = 0;
    int64_t grace_period = 0;
    std::string license_key;
    std::optional<int64_t> license_expires_at;
    std::string key_id;
    std::optional<std::string> sdk_version;
    std::string machine_id;
    std::string fingerprint;
    std::string product_slug;
    Metadata fingerprint_components;
    std::string device_name;
    std::string platform;
    std::optional<Timestamp> created_at;
    Metadata metadata;
    std::optional<License> license;
};

/**
 * @brief Result of local machine-file verification
 */
struct MachineFileVerificationResult {
    bool valid = false;
    std::string code;
    std::string message;
    std::optional<MachineFilePayload> payload;
};

/**
 * @brief Represents a software release
 */
struct Release {
    std::string version;
    std::string channel;  // stable, beta, alpha
    std::string platform; // macos, windows, linux
    std::string product_slug;
    std::optional<Timestamp> published_at;
};

/**
 * @brief Download token for gated releases
 */
struct DownloadToken {
    std::string token;
    std::optional<Timestamp> expires_at;
};

/**
 * @brief Deactivation response
 */
struct Deactivation {
    /// The server issues UUIDs, so this is an opaque string — never assume it is numeric.
    std::string activation_id;
    Timestamp deactivated_at{};
    /// A matching HTTP 404 confirmed the activation was absent. The server
    /// supplied no deactivation timestamp or ID in that case.
    bool already_deactivated = false;
};

/**
 * @brief Heartbeat response from the API
 */
struct HeartbeatResponse {
    std::string object;
    std::string received_at;
};

/**
 * @brief Warning in validation response
 */
struct ValidationWarning {
    std::string code;
    std::string message;
};

/**
 * @brief Offline fallback mode for network failures
 */
enum class OfflineFallbackMode {
    Always,      // Deprecated alias for NetworkOnly; HTTP errors remain authoritative
    NetworkOnly, // Only fallback on network/transport errors
    Disabled     // Never use cached offline artifacts automatically
};

/**
 * @brief Configuration for the LicenseSeat client
 */
struct Config {
    /// API key for authentication (required)
    std::string api_key;

    /// Base URL for the LicenseSeat API (includes /api/v1)
    std::string api_url = "https://licenseseat.com/api/v1";

    /// Product slug to validate licenses against (required)
    std::string product_slug;

    /// Device fingerprint (legacy config name `device_id`, auto-generated if empty)
    std::string device_id;

    /// Path for license cache storage (required for persistence)
    std::string storage_path;

    /// Storage prefix for file names
    std::string storage_prefix = "licenseseat";

    /// Ed25519 public key for offline artifact verification, as the raw 32-byte key
    /// base64-encoded (the `public_key` value from GET /api/v1/signing_keys/{key_id}),
    /// not a PEM/DER encoding.
    ///
    /// Online flows (activate(), checkout_machine_file()) fetch the key from the API and
    /// cache it in memory for this Client. verify_machine_file() and the offline restore
    /// path never fetch: they are the offline entry points. Pin this value for any app
    /// that must verify a stored machine file after a restart or without network.
    std::string signing_public_key;

    /// Key ID for the signing public key
    std::string signing_key_id;

    /// HTTP request timeout in seconds
    int timeout_seconds = 30;

    /// Enable SSL certificate verification. Disabling it is accepted only for
    /// loopback development endpoints.
    bool verify_ssl = true;

    /// Explicitly allow plaintext HTTP for localhost/loopback development only.
    bool allow_insecure_http = false;

    /// Number of retry attempts for failed requests
    int max_retries = 3;

    /// Interval between retries in milliseconds
    int retry_interval_ms = 1000;

    /// Maximum request and response body sizes accepted by the SDK.
    std::size_t max_request_bytes = 1024 * 1024;
    std::size_t max_response_bytes = 1024 * 1024;

    // ========== Auto-Validation Settings ==========

    /// Interval for automatic re-validation in seconds (0 to disable)
    double auto_validate_interval = 3600.0; // 1 hour (matches Swift SDK)

    /// Interval for network status checks when offline (seconds)
    double network_recheck_interval = 30.0;

    // ========== Offline Fallback Settings ==========

    /// Offline fallback mode. Offline authority must be explicitly enabled.
    OfflineFallbackMode offline_fallback_mode = OfflineFallbackMode::Disabled;

    /// Maximum days to allow offline operation locally (0 = disabled)
    int max_offline_days = 0;

    /// Maximum clock skew allowed in milliseconds (for tamper detection)
    double max_clock_skew_ms = 300000.0; // 5 minutes (matches Swift SDK)

    /// Interval for refreshing offline artifacts (seconds)
    double offline_license_refresh_interval = 259200.0; // 3 days (matches Swift SDK)

    /// Enable legacy offline-token fetching as a fallback after machine-file sync fails
    /// Disabled by default; machine files are the preferred offline artifact.
    bool enable_legacy_offline_tokens = false;

    // ========== Heartbeat Settings ==========

    /// Interval for heartbeat in seconds (0 to disable separate heartbeat timer)
    int heartbeat_interval = 300; // 5 minutes

    // ========== Telemetry Settings ==========

    /// Enable telemetry collection (set false to disable)
    bool telemetry_enabled = true;

    /// User-provided app version (included in telemetry)
    std::string app_version;

    /// User-provided build number (included in telemetry)
    std::string app_build;

    // ========== Debug Settings ==========

    /// Enable debug logging
    bool debug = false;

    /// Opt in to version checks without enabling optional telemetry.
    std::string software_version;
};

/**
 * @brief Validation response from the API
 */
struct ValidationResult {
    bool valid = false;
    std::string code;                        // Machine-readable code (when invalid)
    std::string message;                     // Human-readable message (when invalid)
    std::vector<ValidationWarning> warnings; // Non-fatal advisories
    bool offline = false;                    // Whether this was an offline validation
    License license;
    std::optional<Activation> activation; // Present when device was validated
    // Last permissible boundary of a verified offline grant (exclusive Unix seconds).
    std::optional<int64_t> offline_valid_until;
};

/// One activation attempt, including the server's machine-readable refusal when available.
/// The legacy Result and its ErrorCode keep their existing HTTP fallback semantics.
struct ActivationDetails {
    Result<Activation> result;
    std::optional<std::string> api_error_code = std::nullopt;
};

/**
 * @brief Result of restore_license() operation
 *
 * Provides comprehensive information about the session restore attempt,
 * including whether the restore was successful, the current client status,
 * the restored license (if any), and a descriptive message.
 */
struct RestoreResult {
    bool success = false;                         // Whether license was successfully restored
    ClientStatus status = ClientStatus::Inactive; // Current client status
    std::optional<License> license;               // The restored license (if successful)
    std::string message;                          // Human-readable status message
};

// Forward declarations for callback types
class Subscription;
using EventHandler = std::function<void(const std::any&)>;
using AsyncCallback = std::function<void(Result<ValidationResult>)>;
using ActivationCallback = std::function<void(Result<Activation>)>;
using ActivationDetailsCallback = std::function<void(ActivationDetails)>;
using DeactivationCallback = std::function<void(Result<Deactivation>)>;
using OfflineTokenCallback = std::function<void(Result<OfflineToken>)>;
using HeartbeatCallback = std::function<void(Result<HeartbeatResponse>)>;
using RestoreCallback = std::function<void(RestoreResult)>;

/**
 * @brief Entitlement check result
 */
struct EntitlementStatus {
    bool active = false;
    std::string reason; // "no_license", "not_found", "expired", etc.
    std::optional<Timestamp> expires_at;
    std::optional<Entitlement> entitlement;
};

/**
 * @brief Main client for interacting with the LicenseSeat API
 *
 * The Client class provides a high-level interface to the LicenseSeat API.
 * It handles HTTP communication, JSON parsing, caching, auto-validation,
 * and offline fallback internally.
 *
 * Thread Safety: All public methods are thread-safe.
 *
 * ## Event-Driven Architecture
 *
 * Subscribe to SDK events for reactive updates:
 * ```cpp
 * client.on("validation:success", [](const auto& data) {
 *     std::cout << "License validated!" << std::endl;
 * });
 * ```
 *
 * ## Auto-Validation
 *
 * The SDK automatically revalidates licenses periodically. Configure with:
 * ```cpp
 * config.auto_validate_interval = 300.0; // 5 minutes
 * ```
 *
 * ## Offline Fallback
 *
 * When network is unavailable, the SDK automatically falls back to cached
 * offline artifacts. Machine files are preferred; legacy offline tokens are
 * only used when explicitly enabled.
 */
class Client {
  public:
    /// Construct a client with the given configuration
    explicit Client(Config config);

    /// Destructor
    ~Client();

    // Non-copyable
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // Movable
    Client(Client&&) noexcept;
    Client& operator=(Client&&) noexcept;

    // ========== Synchronous API ==========

    /// Validate a license key
    /// @param license_key The license key to validate
    /// @param device_id Optional device ID (uses config if empty)
    [[nodiscard]] Result<ValidationResult> validate(const std::string& license_key,
                                                    const std::string& device_id = "");

    /// Activate a license on this device
    /// @param license_key The license key to activate
    /// @param device_id Optional device ID (uses config if empty)
    /// @param device_name Optional human-readable device name
    /// @param metadata Optional metadata to attach to the activation
    [[nodiscard]] Result<Activation> activate(const std::string& license_key,
                                              const std::string& device_id = "",
                                              const std::string& device_name = "",
                                              const Metadata& metadata = {});

    /// Activate and retain this request's validated error.code. The optional code is empty
    /// on success, local failures and responses without a usable server code.
    [[nodiscard]] ActivationDetails activate_with_details(const std::string& license_key,
                                                         const std::string& device_id = "",
                                                         const std::string& device_name = "",
                                                         const Metadata& metadata = {});

    /// Deactivate a license on this device
    /// @param license_key The license key to deactivate
    /// @param device_id Device ID to deactivate (required)
    [[nodiscard]] Result<Deactivation> deactivate(const std::string& license_key,
                                                  const std::string& device_id);

    // ========== Asynchronous API ==========

    /// Validate a license key asynchronously
    /// @param license_key The license key to validate
    /// @param callback Called when validation completes
    /// @param device_id Optional device ID (uses config if empty)
    void validate_async(const std::string& license_key, AsyncCallback callback,
                        const std::string& device_id = "");

    /// Activate a license asynchronously
    /// @param license_key The license key to activate
    /// @param callback Called when activation completes
    /// @param device_id Optional device ID (uses config if empty)
    /// @param device_name Optional human-readable device name
    /// @param metadata Optional metadata to attach to the activation
    void activate_async(const std::string& license_key, ActivationCallback callback,
                        const std::string& device_id = "", const std::string& device_name = "",
                        const Metadata& metadata = {});

    /// The callback owns the details of this attempt, even if other requests overlap.
    void activate_with_details_async(const std::string& license_key,
                                     ActivationDetailsCallback callback,
                                     const std::string& device_id = "",
                                     const std::string& device_name = "",
                                     const Metadata& metadata = {});

    /// Deactivate a license asynchronously
    /// @param license_key The license key to deactivate
    /// @param callback Called when deactivation completes
    /// @param device_id Device ID to deactivate (required)
    void deactivate_async(const std::string& license_key, DeactivationCallback callback,
                          const std::string& device_id);

    // ========== Heartbeat ==========

    /// Send a heartbeat for a license
    /// @param license_key The license key
    /// @param device_id Optional device ID (uses config if empty)
    [[nodiscard]] Result<HeartbeatResponse> heartbeat(const std::string& license_key,
                                                      const std::string& device_id = "");

    /// Send a heartbeat asynchronously
    /// @param license_key The license key
    /// @param callback Called when heartbeat completes
    /// @param device_id Optional device ID (uses config if empty)
    void heartbeat_async(const std::string& license_key, HeartbeatCallback callback,
                         const std::string& device_id = "");

    // ========== Legacy Offline Tokens ==========

    /// Generate a legacy offline token from the server
    /// Machine files are preferred for new integrations.
    /// @param license_key The license key to generate offline token for
    /// @param device_id Optional device ID (required for hardware_locked licenses)
    /// @param ttl_days Direct calls request 30 days by default. Pass 0 for the plan default.
    /// The server applies the plan maximum to any requested lifetime.
    [[nodiscard]] Result<OfflineToken> generate_offline_token(const std::string& license_key,
                                                              const std::string& device_id = "",
                                                              int ttl_days = 30);

    /// Generate a machine file from the server
    /// @param license_key The license key to generate a machine file for
    /// @param device_id Optional device fingerprint (uses config if empty)
    /// @param ttl_days Requested machine-file lifetime in days, or 0 for the plan default
    [[nodiscard]] Result<MachineFile> checkout_machine_file(const std::string& license_key,
                                                            const std::string& device_id = "",
                                                            int ttl_days = 0);

    /// Request a machine file with explicit server-side grace (0–30 days).
    /// Use the three-argument overload to leave grace to the product policy.
    /// A zero TTL uses the server's default, while zero grace requests none.
    [[nodiscard]] Result<MachineFile> checkout_machine_file(const std::string& license_key,
                                                            const std::string& device_id,
                                                            int ttl_days, int grace_days);

    /// Verify a legacy offline token locally (no network required)
    /// @param offline_token The offline token to verify
    /// @param public_key_b64 Base64-encoded Ed25519 public key (uses config if empty)
    [[nodiscard]] Result<bool> verify_offline_token(const OfflineToken& offline_token,
                                                    const std::string& public_key_b64 = "");

    /// Verify a machine file locally (no network required)
    /// @param machine_file The machine file to verify
    /// @param public_key_b64 Base64-encoded Ed25519 public key (uses config/cache if empty)
    /// @param license_key License key override (uses machine file payload/cache if empty)
    /// @param device_id Device fingerprint override (uses config if empty)
    [[nodiscard]] Result<MachineFileVerificationResult> verify_machine_file(
        const MachineFile& machine_file, const std::string& public_key_b64 = "",
        const std::string& license_key = "", const std::string& device_id = "");

    /// Fetch a signing key for offline verification from the API
    /// @param key_id The key ID to fetch
    [[nodiscard]] Result<std::string> fetch_signing_key(const std::string& key_id);

    /// Sync offline assets (machine files first, legacy tokens only if enabled)
    void sync_offline_assets();

    // ========== Auto-Validation ==========

    /// Start automatic license validation
    /// @param license_key The license key to validate periodically
    void start_auto_validation(const std::string& license_key);

    /// Stop automatic license validation
    void stop_auto_validation();

    /// Check if auto-validation is running
    [[nodiscard]] bool is_auto_validating() const;

    // ========== Heartbeat Timer ==========

    /// Start periodic heartbeat timer
    /// @param license_key The license key to send heartbeats for
    void start_heartbeat(const std::string& license_key);

    /// Stop periodic heartbeat timer
    void stop_heartbeat();

    /// Check if the heartbeat timer is running
    [[nodiscard]] bool is_heartbeat_running() const;

    // ========== Session Restore ==========

    /// Restore license from cached data
    ///
    /// This method handles the complete session restore flow:
    /// 1. Load cached license key from storage
    /// 2. Check connectivity via health()
    /// 3. If online: validate with server
    /// 4. If offline: verify cached machine file, then legacy offline token if present
    /// 5. Start appropriate timers (auto-validation, heartbeat, offline refresh)
    ///
    /// Call this on application startup to restore the previous session.
    ///
    /// @return RestoreResult with success status, client status, and restored license
    [[nodiscard]] RestoreResult restore_license();

    /// Restore license asynchronously
    /// @param callback Called when restore completes
    void restore_license_async(RestoreCallback callback);

    // ========== Status & State ==========

    /// Get the current license status based on cached data
    [[nodiscard]] ValidationResult get_status() const;

    /// Get the currently cached license (if any)
    [[nodiscard]] std::optional<License> current_license() const;

    /// Check if a specific entitlement is active
    /// @param entitlement_key The entitlement key to check
    [[nodiscard]] EntitlementStatus check_entitlement(const std::string& entitlement_key) const;

    /// Check if the client is online (network available)
    [[nodiscard]] bool is_online() const;

    /// Get the current client status
    [[nodiscard]] ClientStatus get_client_status() const;

    // ========== Event Handling ==========

    /// Subscribe to SDK events
    /// @param event Event name (e.g., "validation:success")
    /// @param handler Callback function
    /// @return Subscription handle (call cancel() to unsubscribe)
    Subscription on(const std::string& event, EventHandler handler);

    /// Emit an event (for testing/integration)
    void emit(const std::string& event, const std::any& data = {});

    // ========== Releases ==========

    /// Get the latest release for a product
    /// @param product_slug Product slug (uses config if empty)
    /// @param channel Filter by channel (stable, beta, alpha)
    /// @param platform Filter by platform (macos, windows, linux)
    [[nodiscard]] Result<Release> get_latest_release(const std::string& product_slug = "",
                                                     const std::string& channel = "",
                                                     const std::string& platform = "");

    /// List all releases for a product
    /// @param product_slug Product slug (uses config if empty)
    /// @param channel Filter by channel (stable, beta, alpha)
    /// @param platform Filter by platform (macos, windows, linux)
    [[nodiscard]] Result<std::vector<Release>> list_releases(const std::string& product_slug = "",
                                                             const std::string& channel = "",
                                                             const std::string& platform = "");

    /// Generate a download token for a release
    /// @param version Release version string (e.g., "2.1.0")
    /// @param license_key License key for authorization
    /// @param product_slug Product slug (uses config if empty)
    /// @param platform Optional platform filter
    [[nodiscard]] Result<DownloadToken> generate_download_token(
        const std::string& version, const std::string& license_key,
        const std::string& product_slug = "", const std::string& platform = "");

    // ========== Health & Utility ==========

    /// Check if the API is available (calls /health endpoint)
    [[nodiscard]] Result<bool> health();

    /// Reset SDK state (clear cache, stop timers)
    void reset();

    /// Get the current configuration
    [[nodiscard]] const Config& config() const noexcept;

    /// Get the device ID (auto-generated if not in config)
    [[nodiscard]] const std::string& device_id() const;

    /// Preferred alias for the canonical device fingerprint.
    [[nodiscard]] const std::string& fingerprint() const;

  private:
    class Impl;
    std::shared_ptr<Impl> impl_;
};

/**
 * @brief Subscription handle for event unsubscription
 */
class Subscription {
  public:
    Subscription() = default;
    explicit Subscription(std::function<void()> unsubscribe)
        : unsubscribe_(std::move(unsubscribe)) {}

    /// Cancel this subscription
    void cancel() {
        if (unsubscribe_) {
            unsubscribe_();
            unsubscribe_ = nullptr;
        }
    }

    /// Check if subscription is active
    [[nodiscard]] bool is_active() const { return unsubscribe_ != nullptr; }

  private:
    std::function<void()> unsubscribe_;
};

} // namespace licenseseat
