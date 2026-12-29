# LicenseSeat C++ SDK

[![CI](https://github.com/licenseseat/licenseseat-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/licenseseat/licenseseat-cpp/actions/workflows/ci.yml)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20|%20macOS%20|%20Linux-green.svg)](#platform-support)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

The official C++ SDK for [LicenseSeat](https://licenseseat.com) – the licensing platform for apps, games, and plugins.

> [!TIP]
> Building a **VST/AU plugin** or **Unreal Engine** game? We provide a [Unreal Engine plugin](#unreal-engine-plugin) and a [JUCE adapter for VST/AU plugins](#juce-vst--au--aax).

<p align="center">
  <img src="images/demo-synthdemo.webp" alt="SynthDemo - Example app showing LicenseSeat licensing with FREE tier and PRO features" width="480">
  <img src="images/demo-activation.webp" alt="License activation dialog" width="480">
  <br>
  <em>Demo app showing feature-gated licensing: FREE tier with PRO upgrades</em>
</p>

---

## Features

- **License activation & deactivation** – Activate licenses with automatic device fingerprinting
- **Online & offline validation** – Fingerprint-aware validation with signed offline artifacts
- **Machine files** – AES-256-GCM + Ed25519 machine files for preferred offline validation
- **Session restore** – `restore_license()` restores cached state and prefers machine files offline
- **Client status** – `get_client_status()` returns `Active`, `OfflineValid`, `OfflineInvalid`, `Inactive`, or `Invalid`
- **Entitlement checking** – Check feature access with `check_entitlement()`
- **Local caching** – File-based caching for machine files, license state, and optional legacy offline tokens
- **Auto-validation** – Background validation with configurable intervals
- **Heartbeat** – Track active device usage with manual or automatic heartbeats
- **Network recovery** – Auto-restarts validation/heartbeat when connectivity returns
- **Event system** – Subscribe to license events (validation, heartbeat, revocation, network status, etc.)
- **Thread-safe** – All public methods safe to call from multiple threads
- **Cross-platform** – Windows, macOS, and Linux support
- **Error handling** – Check `Result<T>` before reading a value

---

## Special Packaging

The Unreal Engine and JUCE integrations have different build requirements.

### Unreal Engine Plugin

A complete UE plugin using native `FHttpModule` and `FJsonObject`. No external dependencies.

Declare `UFUNCTION() void OnLicenseChecked(const FLicenseValidationResult& Result);`
in your game mode. After initializing the subsystem, bind the reflected
method to the dynamic delegate. Enable features only on a valid decision.
See the [complete game mode example](integrations/unreal/README.md#usage).

```cpp
FOnValidationComplete Callback;
Callback.BindDynamic(this, &AMyGameMode::OnLicenseChecked);
LicenseSeat->ValidateAsync(LicenseKey, Callback);
```

**Location:** [`integrations/unreal/LicenseSeat/`](integrations/unreal/)

- Blueprint support via `UFUNCTION`/`UPROPERTY`/`USTRUCT`
- `GameInstanceSubsystem` for automatic lifecycle management
- Async API (non-blocking)
- Auto-validation timer
- Ed25519 offline verification (ThirdParty folder pre-populated)

---

### Packaging and TLS

Rebuild your app and shared library together on each 0.x minor upgrade. Shared
objects now include both major and minor numbers in their ABI identifier.

For a TLS error, check the exact HTTPS host, the device clock, installed system
trust roots and the OpenSSL runtime packaged with the app. A certificate hostname
mismatch or a missing trust store has its own diagnostic. Keep certificate
verification enabled. A TLS failure is separate from an invalid license or a
server-side refusal. Include only the SDK version, OS, OpenSSL version and the
error text in a support report. Remove any customer or credential data.

### JUCE: VST / AU / AAX

Use `LicenseSeatJuce` for new plug-ins. Both adapters require the C++17
core SDK and OpenSSL. Add the entire
[`Source` directory](integrations/juce/Source) to your include path and link
`licenseseat::licenseseat` to the plug-in. The compatibility class
`LicenseSeatJuceStandalone` uses that same client and device fingerprint.

```cpp
#include "LicenseSeatJuce.h"

licenseseat::Config config;
config.api_key = "YOUR_PUBLISHABLE_KEY";
config.product_slug = "your-plugin";
config.storage_path = userDataDirectory.getFullPathName().toStdString();
// Keep this adapter alive with your plug-in's shared license state.
auto license = std::make_shared<LicenseSeatJuce>(config);
license->restoreAsync([](bool restored, const juce::String& message) {
    // Update the UI on the message thread. Offer activation if needed.
});
```

Share one adapter per product per host process. Defer activation and network
requests until after plug-in scanning. Read `isValid()` for session access. A
failed recheck reports failure to its callback while an existing unexpired
grant for that same key survives a network outage or an HTTP 408 or 5xx
response. An explicit denial invalidates it. Keep dialogs, disk access, and
network requests outside the audio callback.

See the [CMake setup](integrations/juce/#requirements) and
[shared installation guide](integrations/juce/#multiple-tracks-and-a-shared-per-user-cache)
for per-user storage, independent hosts, device release and offline refresh.

---

### Demo App (SynthDemo)

A compact audio synthesizer demo showing LicenseSeat integration. Built with raylib + raygui.

**Features demonstrated:**
- License activation with auto-closing modal
- Feature gating (free: sine wave, Pro: sawtooth/square/noise)
- Session restore on app restart
- Network status indicators
- Toast notifications

<p align="center">
  <img src="images/demo-admin-view.webp" alt="SDK Admin view showing runtime status, license details, and entitlements" width="600">
  <br>
  <em>SDK Admin view: runtime status, heartbeat, auto-validation, machine file caching, and entitlements</em>
</p>

**Location:** [`demo/`](demo/)

#### Prerequisites

- CMake 3.16+
- C++17 compiler (Clang, GCC, or MSVC)
- OpenSSL (for HTTPS and machine-file AES-256-GCM verification)

```bash
# macOS
brew install cmake openssl

# Ubuntu/Debian
sudo apt install cmake libssl-dev libgl1-mesa-dev libx11-dev libxrandr-dev libxinerama-dev libxcursor-dev libxi-dev

# Alpine Linux
apk add build-base cmake openssl-dev mesa-dev libx11-dev libxrandr-dev libxinerama-dev libxcursor-dev libxi-dev

# Windows (with vcpkg)
vcpkg install openssl
```

#### Build & Run

```bash
cd demo

# Use a dedicated test product. Missing credentials leave the demo in free mode.
export LICENSESEAT_API_KEY="pk_test_example"
export LICENSESEAT_PRODUCT_SLUG="synthdemo"

# Configure (downloads raylib automatically via FetchContent)
cmake -B build

# Build
cmake --build build

# Run
./build/synthdemo.app/Contents/MacOS/synthdemo  # macOS
./build/synthdemo                         # Linux
.\build\Debug\synthdemo.exe               # Windows
```

#### Runtime settings

The native demo uses the hosted HTTPS API by default. Launch the executable
from the same shell in which you set the variables. On macOS you can run
`./build/synthdemo.app/Contents/MacOS/synthdemo` directly.

- `LICENSESEAT_API_KEY` is the publishable test key. Without a key, the free synth runs without online licensing or restoring earlier credentials.
- `LICENSESEAT_PRODUCT_SLUG` defaults to `synthdemo`.
- `LICENSESEAT_API_URL` selects the API endpoint. For a local HTTP server, supply a loopback URL such as `http://127.0.0.1:3000/api/v1` and explicitly set `LICENSESEAT_ALLOW_INSECURE_HTTP=true`. The client rejects remote HTTP.
- `LICENSESEAT_VERIFY_SSL` defaults to `true`. Only a loopback endpoint can disable certificate verification.
- `LICENSESEAT_STORAGE_PATH` overrides the per-user cache. The default separates the API endpoint and product. For an override, supply an absolute directory dedicated to the current endpoint and product. A relative path uses memory only.
- `LICENSESEAT_TIMEOUT_SECONDS` sets the HTTP timeout.
- `LICENSESEAT_ENABLE_LEGACY_OFFLINE_TOKENS` enables the deprecated offline-token fallback when a machine file is unavailable. Leave it unset for normal use.

#### Build Options

```bash
# Release build (faster, smaller binary)
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release

# Specify OpenSSL path (if not found automatically)
cmake -B build -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
```

> [!NOTE]
> **macOS users:** Window management apps like Magnet or Rectangle can cause click delays due to how they intercept mouse events. If you experience slow button responses, try excluding the app from your window manager's settings.

---

## Single-Header Distribution

For projects where adding dependencies is painful (VST plugins, Unreal Engine, embedded systems), we provide an **amalgamated single-header** version of the SDK.

### Download

Download `licenseseat_single.hpp` from the [latest release](https://github.com/licenseseat/licenseseat-cpp/releases).

### Usage

```cpp
// In exactly ONE .cpp file, configure HTTPS before including any httplib header.
#define CPPHTTPLIB_OPENSSL_SUPPORT
#define LICENSESEAT_IMPLEMENTATION
#include "licenseseat_single.hpp"

// In all other files, just include normally:
#include "licenseseat_single.hpp"
```

### Requirements

The single-header still requires two external header-only libraries plus OpenSSL:

- **[nlohmann/json](https://github.com/nlohmann/json)** – JSON parsing (single header)
- **[cpp-httplib](https://github.com/yhirose/cpp-httplib)** – required to compile the implementation, even for offline use
- **OpenSSL** – required for HTTPS and machine-file AES-256-GCM verification in the full SDK path
- **macOS Security.framework** – used by cpp-httplib to load trusted roots from the system Keychain

Both JUCE adapters also require the core SDK and OpenSSL. The `Standalone` class
name is retained for source compatibility; it delegates to the same core client.

### Generate Locally

The single-header is auto-generated by CI on every release. To generate locally:

```bash
mkdir -p dist
python3 scripts/amalgamate.py > dist/licenseseat_single.hpp
```

> [!NOTE]
> The generated `dist/` folder is ignored by Git. Regenerate the header after changing SDK versions, or download `licenseseat_single.hpp` and verify it against `SHA256SUMS` from the [same release](https://github.com/licenseseat/licenseseat-cpp/releases).

---

## Installation

### Windows DLL for Delphi, VB6 and C

The optional [C binding](bindings/c/README.md) provides seven undecorated
exports, including local machine-file verification. Choose the DLL by process
architecture. VB6 uses x86. The Windows C archives include the C header, import
library and ready-to-import Delphi and VB6 declarations.

### CMake (FetchContent)

For an application build, disable the SDK's own tests and examples before
adding it. Building the SDK tests requires GoogleTest.

```cmake
include(FetchContent)
set(LICENSESEAT_BUILD_TESTS OFF)
set(LICENSESEAT_BUILD_EXAMPLES OFF)

FetchContent_Declare(
    licenseseat
    GIT_REPOSITORY https://github.com/licenseseat/licenseseat-cpp.git
    GIT_TAG        v0.9.1
)
FetchContent_MakeAvailable(licenseseat)

target_link_libraries(your_target PRIVATE licenseseat::licenseseat)
```

### Manual Build

```bash
git clone --branch v0.9.1 https://github.com/licenseseat/licenseseat-cpp.git
cd licenseseat-cpp
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DLICENSESEAT_BUILD_TESTS=OFF -DLICENSESEAT_BUILD_EXAMPLES=OFF
cmake --build build
sudo cmake --install build
```

### Dependencies

**Bundled (no installation needed):**
- nlohmann/json – JSON parsing
- cpp-httplib – HTTP client
- PicoSHA2 – SHA-256 hashing

**External (the only thing you need to install):**
- OpenSSL – for HTTPS, Ed25519 verification, and machine-file AES-256-GCM

On macOS, direct single-header consumers must also link `Security.framework` so
HTTPS verification can use trusted roots from the system Keychain. The CMake
target supplies this framework automatically.

```bash
# Ubuntu/Debian
sudo apt install libssl-dev

# macOS (usually pre-installed, or:)
brew install openssl

# Windows
# vcpkg install openssl
```

That's it. No other dependencies to install.

---

## Quick Start

Create a client for one product. Give it a private, absolute per-user data
directory that survives restarts. A tilde in a C++ string is a literal
character. A cache path alone does not enable offline access.

The following functions run synchronously. Call them on a worker thread.
Use `restore_pro` at startup. Call `activate_pro` only after a user asks to
activate this installation. A successful activation reserves a seat. Check
validation and the feature entitlement separately before enabling Pro.

```cpp
#include <licenseseat/licenseseat.hpp>
#include <string>

bool restore_pro(licenseseat::Client& client) {
    const auto restored = client.restore_license();
    return restored.success && client.check_entitlement("pro").active;
}

bool activate_pro(licenseseat::Client& client, const std::string& key) {
    const auto seat = client.activate(key);
    if (seat.is_error()) {
        return false;
    }
    const auto decision = client.validate(key, client.device_id());
    return decision.is_ok() && decision.value().valid &&
           client.check_entitlement("pro").active;
}
```

An unavailable Pro feature can also mean the current plan excludes Pro.
Keep the activation if validation fails temporarily. Give the user a way to
retry validation without requesting another seat.

### Run one example operation

Build with `LICENSESEAT_BUILD_EXAMPLES=ON`. The [console example](examples/basic_usage.cpp)
takes one command. With no arguments it prints usage without contacting the API.
Use a dedicated test product and set these variables in the example process.

| Setting | Value |
| --- | --- |
| `LICENSESEAT_EXAMPLE_API_KEY` | Publishable key for the test product with the required client permissions |
| `LICENSESEAT_EXAMPLE_PRODUCT_SLUG` | Your test product slug |
| `LICENSESEAT_EXAMPLE_STORAGE` | Absolute private cache directory for this installation |
| `LICENSESEAT_EXAMPLE_LICENSE_KEY` | Test key for activate, validate or deactivate |
| `LICENSESEAT_EXAMPLE_VERSION` | Installed app version when using version limits |

Run `basic_usage restore` to check a saved installation, or
`basic_usage validate` to check a key. The `activate` command requests a seat
and validates it. The separate `deactivate` command releases that device.
No other command requests release. Keep keys out of logs and shell history.

---

## Session Restore

Use the result of `restore_license()` for this launch. Later, recheck the
current decision and entitlement at the point of use. Offline restoration
requires the [offline settings](#5-enable-offline-support-optional) below.

```cpp
const auto restored = client.restore_license();
if (restored.success) {
    // Check client.check_entitlement("pro").active for a paid feature.
} else if (restored.status == licenseseat::ClientStatus::Inactive) {
    // Offer activation if there is no saved installation.
} else {
    // Stay in free mode and offer a retry. Keep the saved installation.
}
```

## Integration Guide

Step-by-step guide to integrating LicenseSeat into your C++ application.

### 1. Get Your Credentials

From your [LicenseSeat Dashboard](https://licenseseat.com/dashboard):

1. **API Key** — Go to Settings → API Keys → Copy your `pk_live_*` key
2. **Product Slug** — Go to Products → Click your product → Copy the slug from the URL

> [!NOTE]
> Use a publishable `pk_*` key scoped to your product. Grant the operations your app uses, including activation for first use. Keep `sk_*` keys on the server.

### 2. Add the SDK

**CMake FetchContent (recommended):**
```cmake
include(FetchContent)
set(LICENSESEAT_BUILD_TESTS OFF)
set(LICENSESEAT_BUILD_EXAMPLES OFF)
FetchContent_Declare(licenseseat
    GIT_REPOSITORY https://github.com/licenseseat/licenseseat-cpp.git
    GIT_TAG v0.9.1)
FetchContent_MakeAvailable(licenseseat)
target_link_libraries(your_target PRIVATE licenseseat::licenseseat)
```

### 3. Initialize and validate

The following fragments share a client and a license key from your app.
Set any offline policy before constructing the client.

```cpp
licenseseat::Config config;
config.api_key = "pk_test_example";
config.product_slug = "your-product";
config.storage_path = private_cache_directory;
config.software_version = installed_app_version;
config.telemetry_enabled = false;
licenseseat::Client client(config);

const auto decision = client.validate(license_key, client.device_id());
if (decision.is_ok() && decision.value().valid) {
    // Check specific entitlements before enabling paid features.
}
```

### 4. Activate a device

Use the same fingerprint for activation, validation and offline provisioning.
The SDK generates one by default. If you supply your own, persist a stable ID
of 8–255 bytes per installation. Shorter IDs cannot verify a machine file.
After activation succeeds, validate the installation as in the quick start.

```cpp
auto attempt = client.activate_with_details(license_key);
if (attempt.result.is_ok()) {
    // Validate this installation.
} else if (attempt.api_error_code == "seat_limit_exceeded") {
    // Offer device management.
} else {
    // Handle the refusal or transport error without granting access.
}
```

### 5. Enable offline support (optional)

Set a persistent cache directory and these fields on `config` **before**
creating the client. Use your trusted signing key and ID.

```cpp
config.signing_public_key = trusted_public_key_base64;
config.signing_key_id = trusted_key_id;
config.offline_fallback_mode = licenseseat::OfflineFallbackMode::NetworkOnly;
config.max_offline_days = 7;
```

After activation, confirm the signed machine file is available before
telling users they can disconnect. Test a disconnected restart with the
same fingerprint and storage. See [the offline flow](#offline-support).

### 6. Background validation

```cpp
#include <licenseseat/events.hpp>

// Subscribe before starting. Cancel the subscription when the view closes.
auto subscription = client.on(licenseseat::events::VALIDATION_FAILED,
                              [](const std::any&) {
    // Schedule a UI update and check the current status on the app thread.
});
client.start_auto_validation(license_key);
```

A failed request alone cannot tell you that a license expired.

---

## Configuration

```cpp
licenseseat::Config config;

// Required
config.api_key = "your-api-key";
config.product_slug = "your-product";

// Optional - API settings
config.api_url = "https://licenseseat.com/api/v1";  // Default
config.timeout_seconds = 30;
config.max_retries = 3;

// Optional - Device identification
config.device_id = "";  // Legacy config name; auto-generates the device fingerprint if empty

// Optional - Offline support
config.signing_public_key = "base64-ed25519-public-key";  // Pre-configure for offline
config.offline_fallback_mode = licenseseat::OfflineFallbackMode::NetworkOnly;
config.max_offline_days = 30;

// Optional - Caching
config.storage_path = "";  // Path for license cache (empty = no persistence)

// Optional - Auto-validation
config.auto_validate_interval = 3600.0;  // Seconds between background validations

// Optional - Heartbeat
config.heartbeat_interval = 300;  // Seconds between auto-heartbeats (0 to disable)

// Optional - Telemetry
config.telemetry_enabled = true;   // Set false to disable
config.app_version = "2.1.0";     // Included in telemetry
config.app_build = "142";         // Included in telemetry
```

When you sell version-limited updates, set `config.software_version` to the actual
app version (for example `"3.2.1"`). This explicit request field takes precedence
over `app_version` in telemetry. It applies to activation, validation, heartbeats
and offline-grant requests, including when telemetry is disabled. Use 1–64
visible ASCII characters without spaces.

### Handling version limits and first activation

The `updates` entitlement includes `minimum_version` and `below_version` when
the publisher sets them. The minimum is inclusive and the upper limit is
exclusive. For example, a range from `2.0.0` to below `3.0.0` covers `2.0.0`
and excludes `3.0.0`.

For activation and heartbeat, the server can return HTTP 403 with
`version_not_entitled`. The C++ SDK deliberately groups this with other
permission refusals under `ErrorCode::PermissionDenied`. A missing API scope
can produce the same enum. Use the validation code before displaying a
version-specific prompt. A refused heartbeat does not renew the device session.

Validation can succeed as an HTTP request with `valid: false`. Check the
decision before granting access. The license itself can still have active
status when the installed version is outside its range.

```cpp
auto result = client.validate(license_key, device_id);
if (result.is_ok() && !result.value().valid) {
    const auto& code = result.value().code;
    if (code == "version_not_entitled") {
        // Offer a covered app version or the option to upgrade.
    } else if (code == "not_started") {
        // Offer online activation. Validation alone does not start the term.
    }
}
```

A key waiting for first activation has no start or expiry date yet. A
heartbeat for that key returns HTTP 422 and `ErrorCode::LicenseNotStarted`.
Only the first successful online activation starts its term.

### Configuration Options

| Option                   | Type   | Default                            | Description                                        |
| ------------------------ | ------ | ---------------------------------- | -------------------------------------------------- |
| `api_key`                | string | *required*                         | API key for authentication                         |
| `product_slug`           | string | *required*                         | Product identifier                                 |
| `api_url`                | string | `https://licenseseat.com/api/v1`   | API endpoint                                       |
| `timeout_seconds`        | int    | `30`                               | HTTP request timeout                               |
| `max_retries`            | int    | `3`                                | Retry attempts for failed requests                 |
| `device_id`              | string | `""`                               | Device fingerprint (legacy config name, auto-generated if empty) |
| `signing_public_key`     | string | `""`                               | Ed25519 public key for machine files and legacy offline tokens |
| `offline_fallback_mode`  | enum   | `Disabled`                         | Explicitly enable transport-error fallback with `NetworkOnly` |
| `max_offline_days`       | int    | `0`                                | Local offline restore limit in days (`0` disables offline authority) |
| `storage_path`           | string | `""`                               | Path for license cache (empty = no persistence)    |
| `auto_validate_interval` | double | `3600.0`                           | Seconds between auto-validation cycles             |
| `telemetry_enabled`      | bool   | `true`                             | Enable anonymous telemetry collection              |
| `app_version`            | string | `""`                               | App version included in telemetry                  |
| `software_version`       | string | `""`                               | Explicit licensing version, even with telemetry off |
| `app_build`              | string | `""`                               | Build number included in telemetry                 |
| `heartbeat_interval`     | int    | `300`                              | Seconds between auto-heartbeats (0 to disable)     |

---

## Telemetry & Privacy

The SDK collects anonymous platform telemetry to help developers understand their user base. This data is sent alongside every API request (validation, activation, heartbeat, etc.) and includes the following fields:

| Field               | Type   | Example                  | Description                                            |
| ------------------- | ------ | ------------------------ | ------------------------------------------------------ |
| `sdk_name`          | string | `"cpp"`                  | Always `"cpp"` for this SDK                            |
| `sdk_version`       | string | `"0.9.1"`               | SDK version                                            |
| `os_name`           | string | `"macOS"`                | Operating system (`"macOS"`, `"Windows"`, `"Linux"`)   |
| `os_version`        | string | `"15.3"`                 | OS version string                                      |
| `platform`          | string | `"native"`               | Always `"native"` for this SDK                         |
| `device_model`      | string | `"Mac14,2"`              | Hardware model identifier                              |
| `device_type`       | string | `"desktop"`              | Device type (`"desktop"`, `"server"`, `"unknown"`)     |
| `architecture`      | string | `"arm64"`                | CPU architecture (`"arm64"`, `"x64"`, `"x86"`, `"arm"`) |
| `cpu_cores`         | int    | `10`                     | Number of logical CPU cores                            |
| `memory_gb`         | int    | `16`                     | Total system RAM in GB (rounded)                       |
| `locale`            | string | `"en_US.UTF-8"`          | System locale string                                   |
| `language`           | string | `"en"`                   | Two-letter language code extracted from locale          |
| `timezone`          | string | `"America/New_York"`     | System timezone                                        |
| `screen_resolution` | string | `"1920x1080"`            | Primary display resolution                             |
| `app_version`       | string | `"2.1.0"`               | User-provided via `config.app_version`                 |
| `app_build`         | string | `"142"`                  | User-provided via `config.app_build`                   |

No personally identifiable information is collected. Fields that cannot be determined on a given platform are omitted from the payload.

To include your application version in telemetry:

```cpp
config.app_version = "2.1.0";
config.app_build = "142";
```

To disable telemetry entirely:

```cpp
config.telemetry_enabled = false;
```

---

## Heartbeat

Heartbeats let the server know a device is actively using a license. This powers the "last seen" timestamp and active-device analytics in the LicenseSeat dashboard.

### Manual Heartbeat

Send a one-off heartbeat at any time:

```cpp
auto result = client.heartbeat("LICENSE-KEY");

if (result.is_ok()) {
    std::cout << "Heartbeat received at: " << result.value().received_at << "\n";
}

// Async variant
client.heartbeat_async("LICENSE-KEY", [](auto result) {
    if (result.is_ok()) {
        std::cout << "Heartbeat sent\n";
    }
});
```

### Auto-Heartbeat Timer

Start a background timer that sends heartbeats at a regular interval:

```cpp
// Configure interval (default is 300 seconds / 5 minutes)
config.heartbeat_interval = 600;  // Every 10 minutes (0 to disable)

licenseseat::Client client(config);

// Start the timer
client.start_heartbeat("LICENSE-KEY");

// Check if running
if (client.is_heartbeat_running()) {
    std::cout << "Heartbeat timer is active\n";
}

// Stop when done (also stops automatically on destruction)
client.stop_heartbeat();
```

Heartbeats are also sent automatically as part of each auto-validation cycle, so if you are already using `start_auto_validation()` you may not need a separate heartbeat timer.

---

## API Reference

### Validation

A validation decision can arrive with HTTP 200 and `valid: false`.
Transport, authentication and request failures can return errors instead.
Treat both outcomes as a reason to withhold access.

```cpp
auto result = client.validate(license_key, client.device_id());
if (result.is_error()) {
    std::cerr << "Validation request failed.\n";
} else if (!result.value().valid) {
    // Use the documented decision code to choose the next step.
    std::cerr << "Access denied.\n";
} else {
    const auto& license = result.value().license;
    std::cout << "Seats used: " << license.active_seats() << "\n";
    if (license.seat_limit()) {
        std::cout << "Seat limit: " << *license.seat_limit() << "\n";
    }
}
```

> [!IMPORTANT]
> For **hardware-locked** licenses, you must provide a `device_id` to validate:
> ```cpp
> auto result = client.validate("LICENSE-KEY", device_id);
> ```
> Without it, validation may return `valid: false` with code `device_not_activated`.

### Async Validation

```cpp
client.validate_async("LICENSE-KEY", [](licenseseat::Result<licenseseat::ValidationResult> result) {
    if (result.is_ok() && result.value().valid) {
        // License is valid
    }
});
```

### Activation

Activation binds a license to a device. Use `activate_with_details` when you need the
specific reason a server refused activation. Each call returns its own `ActivationDetails`.
The original `activate` call continues to return `Result<Activation>`.

```cpp
auto details = client.activate_with_details("LICENSE-KEY", device_id, "My MacBook Pro");
const auto& result = details.result;

if (result.is_ok()) {
    std::cout << "Device activated. Validate access next.\n";
} else if (details.api_error_code == "organization_limit_reached") {
    std::cerr << "This product cannot accept another activation. Contact the publisher.\n";
} else if (details.api_error_code == "validation_failed") {
    std::cerr << "Check the activation request.\n";
} else {
    switch (result.error_code()) {
        case licenseseat::ErrorCode::SeatLimitExceeded:
            std::cerr << "All seats on this license are in use.\n";
            break;
        case licenseseat::ErrorCode::DeviceAlreadyActivated:
            std::cerr << "Device already activated\n";
            break;
        default:
            std::cerr << "Activation failed. Contact the publisher.\n";
    }
}
```

The server may return HTTP 422 for all three cases. Only `seat_limit_exceeded`
identifies a full license. A publisher limit and a generic validation failure both
map to the existing `ErrorCode::ValidationFailed`. Older servers may only send
`validation_failed`. The optional `api_error_code` is empty after success, a
local or transport failure, or a response without a usable nested `error.code`.

For asynchronous activation use `client.activate_with_details_async(key, callback, device_id)`
with a callback accepting `licenseseat::ActivationDetails` by value. Call only one
activation method per attempt. An `activation:error` event keeps its `error` message
and includes a `code` entry when available. Use the per-call result to match a
refusal to a particular request when multiple activations overlap.

### Deactivation

Deactivation removes a device from a license, freeing a seat.

```cpp
auto result = client.deactivate("LICENSE-KEY", device_id);

if (result.is_ok()) {
    std::cout << (result.value().already_deactivated
        ? "Device was already removed\n"
        : "Device deactivated\n");
} else {
    std::cout << "Could not confirm deactivation\n";
}
```

If the seat was already removed, the server can answer HTTP 404 with
`activation_not_found`. The client clears only the matching local activation
and returns `already_deactivated = true`. The activation ID and deactivation
time are unavailable in that case. Older servers use the exact 404 pair
`not_found` and `Activation not found.`. Other 404s leave local state intact.

### Entitlement Checks

```cpp
// Simple boolean check (uses cached license data)
if (client.check_entitlement("pro").active) {
    enable_pro_features();
}

// Detailed check with reason
auto entitlement = client.check_entitlement("feature-key");
if (entitlement.active) {
    // Feature unlocked
} else {
    std::cout << "Not available: " << entitlement.reason << "\n";
}
```

### Metadata Access

Licenses can have custom key-value metadata attached. Access it from the `License` object:

```cpp
auto result = client.validate("LICENSE-KEY");
if (result.is_ok() && result.value().valid) {
    const auto& license = result.value().license;

    // Access license-level metadata
    const auto& metadata = license.metadata();  // std::map<std::string, std::string>

    // Check for a specific key
    if (metadata.count("customer_id")) {
        std::string customer_id = metadata.at("customer_id");
        std::cout << "Customer ID: " << customer_id << "\n";
    }

    // Iterate all metadata
    for (const auto& [key, value] : metadata) {
        std::cout << key << " = " << value << "\n";
    }
}
```

Entitlements can also have their own per-feature metadata:

```cpp
for (const auto& ent : license.active_entitlements()) {
    std::cout << "Entitlement: " << ent.key << "\n";

    // Per-entitlement metadata
    for (const auto& [key, value] : ent.metadata) {
        std::cout << "  " << key << " = " << value << "\n";
    }
}
```

If you still rely on legacy offline tokens, metadata is accessed directly there too:

```cpp
// License metadata from offline token
for (const auto& [key, value] : offline_token.token.metadata) {
    std::cout << key << " = " << value << "\n";
}

// Entitlement metadata from offline token
for (const auto& ent : offline_token.token.entitlements) {
    for (const auto& [key, value] : ent.metadata) {
        std::cout << "  " << key << " = " << value << "\n";
    }
}
```

### Status

Get the current cached license status without making a network request.

```cpp
auto status = client.get_status();

std::cout << "Valid: " << (status.valid ? "yes" : "no") << "\n";
std::cout << "Code: " << status.code << "\n";
```

### Reset

Clear all cached data (license, machine files, legacy offline tokens, etc.).

```cpp
client.reset();
```

---

## Offline Support

The [Python example](examples/python/README.md) calls the same C++ machine-file verifier through a local process for disconnected installations.

The SDK supports offline license validation with two artifacts:

- `machine files` are the preferred path. They are encrypted with AES-256-GCM, signed with Ed25519, and bound to the local fingerprint.
- `offline tokens` remain available only as a legacy compatibility path and use Ed25519 signatures only.

### Automatic (Recommended)

Enable offline use explicitly, pin your organization's signing key, and use a
persistent cache. Offline access is disabled by default. The public key is a raw
32-byte Ed25519 key encoded as Base64; see [Pinning the signing key](#pinning-the-signing-key).

```cpp
config.storage_path = "/path/to/cache";
config.signing_public_key = "YOUR_BASE64_RAW_ED25519_PUBLIC_KEY";
config.signing_key_id = "YOUR_ORGANIZATION_SIGNING_KEY_ID";
config.offline_fallback_mode = licenseseat::OfflineFallbackMode::NetworkOnly;
config.max_offline_days = 30;  // Choose the offline duration your product permits
licenseseat::Client client(config);

auto activated = client.activate("LICENSE-KEY");
if (activated.is_error()) throw std::runtime_error(activated.error_message());
// Activation saves the local session and attempts machine-file sync. Check
// checkout explicitly before telling a user that offline access is ready.
auto machine = client.checkout_machine_file("LICENSE-KEY");
if (machine.is_error()) throw std::runtime_error(machine.error_message());

// A later process uses the SAME configuration, cache path and fingerprint:
// licenseseat::Client restarted(config);
// auto restored = restarted.restore_license();
// Check restored.success; OfflineValid means the signed cache was verified.
```

The key must be part of trusted application configuration, not a key supplied by
the end user alongside the certificate. Keys fetched online are trusted only for
that Client's lifetime. A pinned key permits verification after an offline restart.
Without one, an offline cold start fails with `no_public_key`, and `checkout_machine_file()`
emits `events::MACHINE_FILE_SIGNING_KEY_UNPINNED` (payload: `kid`, `publicKey`) to flag
the gap while you are still online.
`activate()` success alone does not guarantee its best-effort offline sync succeeded.
Signed certificate and license expiry can shorten the configured offline period.

For a specific checkout, request the lifetime and grace period in **days**.
The server applies the product's policy. Keep the same device fingerprint as activation.

```cpp
// Seven days of validity, then up to fourteen days of grace.
auto extended = client.checkout_machine_file("LICENSE-KEY", "", 7, 14);
// Use the server's default lifetime and request no grace.
auto strict = client.checkout_machine_file("LICENSE-KEY", "", 0, 0);
```

Omit the fourth argument to keep the server's default grace. An explicit
value must be 0–30. Automatic refreshes leave the lifetime and grace
to the server. A direct `generate_offline_token` call still requests
30 days unless you pass `0` for the plan default or a specific number
of days. The plan maximum can shorten an explicit request.

Check the returned result before relying on a new certificate. After
offline validation, `get_status().offline_valid_until` is the exclusive
Unix time bound after applying the signed window, any machine-file
grace, license expiry and the local `max_offline_days` cap. A perpetual
license still needs a fresh grant once its offline window ends.

If you still need the old token path, keep the configuration above and enable it explicitly:

```cpp
config.enable_legacy_offline_tokens = true;
licenseseat::Client client(config);

const auto activated = client.activate(license_key);
if (activated.is_ok()) {
    // Confirm offline readiness separately before disconnecting.
}
```

### Manual Storage

For custom storage (encrypted, database, etc.), store the machine file certificate directly.
`verify_machine_file()` is the offline entry point and never fetches the signing key, so pin
`config.signing_public_key` (see [Pinning the signing key](#pinning-the-signing-key)).
If using curl on an online helper computer, activate and request the certificate
with the TARGET machine's `client.fingerprint()`. Use `"include": ["license"]`
to include license details. Transfer `data.attributes.certificate`, not the JSON
response wrapper. A wrong fingerprint prevents decryption; omitting the include
leaves `payload.license` empty.

```cpp
// Save (online)
auto checkout = client.checkout_machine_file("LICENSE-KEY");
if (checkout.is_error()) throw std::runtime_error(checkout.error_message());
save_to_secure_storage(checkout.value().certificate);

// Load and verify (offline)
licenseseat::MachineFile loaded;
loaded.certificate = load_from_secure_storage();
loaded.license_key = "LICENSE-KEY";
loaded.fingerprint = client.fingerprint();

auto verified = client.verify_machine_file(loaded);
if (verified.is_ok() && verified.value().valid && verified.value().payload) {
    const auto& payload = *verified.value().payload;
    if (payload.license) {
        std::cout << "Plan: " << payload.license->plan_key() << "\n";
    }
}
```

Read a certificate's signing-key identifier with `licenseseat::crypto::machine_file_key_id(loaded)`
(it works for checked-out, stored and hand-imported certificates). While online and without a pin,
you can `client.fetch_signing_key(kid)` and pass the key to `verify_machine_file(loaded, key)`.

This direct verifier never contacts the network and does not import a session for
`restore_license()`. For custom storage, load and verify the certificate on every
startup. Use the SDK-managed workflow above for automatic session restore and its
configured fallback policy. See the [complete offline integration guide](docs/offline-integration.md).

If you still need portable JSON serialization for a legacy integration, use offline tokens explicitly:

```cpp
#include <licenseseat/json.hpp>

// Use a previously activated test installation and a trusted signing key.
const auto issued = client.generate_offline_token(license_key);
if (issued.is_ok()) {
    const auto token_json = licenseseat::json::offline_token_to_json(issued.value());
    const auto loaded = licenseseat::json::offline_token_from_json(token_json);
    const auto verified = client.verify_offline_token(loaded, trusted_public_key_base64);
    if (verified.is_ok() && verified.value()) {
        // Continue checking the current device, product and access policy.
    }
}
```

### Pre-configured Public Key

### Pinning the signing key

For simpler deployments, and for any app that must verify offline after a restart,
pre-configure the signing public key. Use the `public_key` value returned by
`GET /api/v1/signing_keys/{key_id}` verbatim: it is the raw 32-byte Ed25519 key,
base64-encoded (44 characters). A PEM/DER string (`MCowBQYDK2VwAyEA...`) is rejected.

```cpp
licenseseat::Config config;
config.api_key = "your-api-key";
config.product_slug = "your-product";
config.signing_public_key = "<44-char base64 public_key from /api/v1/signing_keys/{key_id}>";
config.offline_fallback_mode = licenseseat::OfflineFallbackMode::NetworkOnly;
config.max_offline_days = 30;

licenseseat::Client client(config);

// Now verify_offline_token can use the pre-configured key
auto result = client.verify_offline_token(offline_token);  // No key param needed
```

### Offline Token Fields

| Field              | Type     | Description                                      |
| ------------------ | -------- | ------------------------------------------------ |
| `license_key`      | string   | The license key                                  |
| `product_slug`     | string   | Product identifier                               |
| `plan_key`         | string   | Plan identifier (e.g., "pro-annual")             |
| `mode`             | string   | License mode ("hardware_locked" or "floating")   |
| `seat_limit`       | int      | Maximum allowed activations                      |
| `fingerprint`      | string   | Preferred binding field for the local machine    |
| `device_id`        | string   | Legacy alias for `fingerprint`                    |
| `iat`              | int64    | Issued at (Unix timestamp)                       |
| `exp`              | int64    | Expires at (Unix timestamp)                      |
| `nbf`              | int64    | Not valid before (Unix timestamp)                |
| `license_expires_at` | int64  | License expiration (Unix timestamp, may be 0)    |
| `kid`              | string   | Key ID for fetching the signing public key       |
| `entitlements`     | array    | List of entitlements with keys and expiration    |
| `metadata`         | object   | Custom metadata attached to the license          |

---

## Auto-Validation

The SDK can automatically validate licenses in the background at configurable intervals.

```cpp
// Configure interval (in seconds)
config.auto_validate_interval = 3600.0;  // Every hour

licenseseat::Client client(config);

// Start auto-validation
client.start_auto_validation("LICENSE-KEY");

// Check if running
if (client.is_auto_validating()) {
    std::cout << "Auto-validation is active\n";
}

// Stop when done
client.stop_auto_validation();
```

---

## Events

Subscribe to license events for reactive updates.

```cpp
#include <licenseseat/events.hpp>

// Subscribe to validation success
auto sub1 = client.on(licenseseat::events::VALIDATION_SUCCESS, [](const std::any& data) {
    std::cout << "License validated successfully!\n";
});

// Subscribe to validation failure
auto sub2 = client.on(licenseseat::events::VALIDATION_FAILED, [](const std::any& data) {
    std::cout << "License validation failed\n";
});

// Subscribe to machine-file readiness
auto sub3 = client.on(licenseseat::events::MACHINE_FILE_READY, [](const std::any& data) {
    std::cout << "Machine file cached\n";
});

// Later: cancel subscriptions
sub1.cancel();
sub2.cancel();
sub3.cancel();
```

### Available Events

| Event Name                       | Description                                  |
| -------------------------------- | -------------------------------------------- |
| `LICENSE_LOADED`                 | License data loaded from cache               |
| `LICENSE_REVOKED`                | License has been revoked by server           |
| `ACTIVATION_START`               | Activation request starting                  |
| `ACTIVATION_SUCCESS`             | Device activated successfully                |
| `ACTIVATION_ERROR`               | Activation failed                            |
| `VALIDATION_START`               | Validation request starting                  |
| `VALIDATION_SUCCESS`             | License validated successfully (online)      |
| `VALIDATION_FAILED`              | License validation returned invalid          |
| `VALIDATION_ERROR`               | Validation request failed (network, etc.)    |
| `VALIDATION_AUTH_FAILED`         | Authentication failed (invalid API key)      |
| `VALIDATION_OFFLINE_SUCCESS`     | Offline artifact verified successfully       |
| `VALIDATION_OFFLINE_FAILED`      | Offline artifact verification failed         |
| `VALIDATION_AUTO_FAILED`         | Auto-validation cycle failed                 |
| `DEACTIVATION_START`             | Deactivation request starting                |
| `DEACTIVATION_SUCCESS`           | Device deactivated successfully              |
| `DEACTIVATION_ERROR`             | Deactivation failed                          |
| `NETWORK_ONLINE`                 | Network connectivity restored                |
| `NETWORK_OFFLINE`                | Network connectivity lost                    |
| `AUTOVALIDATION_CYCLE`           | Auto-validation cycle completed              |
| `AUTOVALIDATION_STOPPED`         | Auto-validation stopped                      |
| `OFFLINE_TOKEN_FETCHING`         | Fetching legacy offline token from server    |
| `OFFLINE_TOKEN_FETCHED`          | Legacy offline token fetched successfully    |
| `OFFLINE_TOKEN_FETCH_ERROR`      | Failed to fetch legacy offline token         |
| `OFFLINE_TOKEN_READY`            | Legacy offline token ready for use           |
| `OFFLINE_TOKEN_VERIFIED`         | Legacy offline token verified locally        |
| `OFFLINE_TOKEN_VERIFICATION_FAILED` | Legacy offline token local verification failed |
| `MACHINE_FILE_FETCHING`          | Fetching machine file from server            |
| `MACHINE_FILE_FETCHED`           | Machine file fetched successfully            |
| `MACHINE_FILE_FETCH_ERROR`       | Failed to fetch machine file                 |
| `MACHINE_FILE_READY`             | Machine file cached for offline use          |
| `MACHINE_FILE_VERIFIED`          | Machine file verified locally                |
| `MACHINE_FILE_VERIFICATION_FAILED` | Machine file verification failed           |
| `HEARTBEAT_SUCCESS`              | Heartbeat sent successfully                  |
| `HEARTBEAT_ERROR`                | Heartbeat request failed                     |
| `SDK_RESET`                      | SDK state reset                              |
| `SDK_ERROR`                      | SDK encountered an error                     |

---

## Thread Safety

All public methods are thread-safe. The SDK uses internal mutexes to protect shared state.

```cpp
// Finish both operations before the client goes out of scope.
std::thread t1([&client]() {
    const auto decision = client.validate("KEY", client.device_id());
    if (decision.is_error() || !decision.value().valid) {
        // Schedule an access update on the app thread.
    }
});
std::thread t2([&client]() {
    // This snapshot may predate the other thread's request.
    const auto snapshot = client.get_status();
    if (snapshot.valid) {
        // Refresh the status display.
    }
});
t1.join();
t2.join();
```

The JUCE adapters read a cached 64-bit deadline atomically in `isValid()`.
Check atomic and clock behavior on your audio target. Keep the owner alive until
processing has stopped.

---

## Error Handling

Check `Result<T>` before reading the value. For validation, also inspect `valid`.

```cpp
auto result = client.validate("LICENSE-KEY");

if (result.is_ok()) {
    auto& validation = result.value();
    // Success - check validation.valid for license validity
} else {
    // Error - network, auth, or API error
    std::cerr << "Error: " << licenseseat::error_code_to_string(result.error_code()) << "\n";

    switch (result.error_code()) {
        case licenseseat::ErrorCode::NetworkError:
            // No network connectivity
            break;
        case licenseseat::ErrorCode::LicenseNotFound:
            // Invalid license key
            break;
        case licenseseat::ErrorCode::AuthenticationFailed:
            // Invalid API key
            break;
        case licenseseat::ErrorCode::SeatLimitExceeded:
            // Too many activations
            break;
        // ... handle other cases
    }
}
```

### Error Codes

| Code                    | Description                                 |
| ----------------------- | ------------------------------------------- |
| `Success`               | Operation completed successfully            |
| `NetworkError`          | HTTP request failed (no connectivity)       |
| `ConnectionTimeout`     | Request timed out                           |
| `SSLError`              | TLS handshake, certificate, hostname or trust store error |
| `InvalidLicenseKey`     | License key format is invalid               |
| `LicenseNotFound`       | License key not found in system             |
| `LicenseExpired`        | License has expired                         |
| `LicenseRevoked`        | License has been revoked                    |
| `LicenseSuspended`      | License is suspended                        |
| `LicenseNotActive`      | License is not active                       |
| `LicenseNotStarted`     | License has not started yet. See [first activation](#handling-version-limits-and-first-activation). |
| `SeatLimitExceeded`     | Maximum activations reached                 |
| `ActivationNotFound`    | Device activation not found                 |
| `DeviceAlreadyActivated`| Device is already activated                 |
| `ProductNotFound`       | Product slug not found                      |
| `ReleaseNotFound`       | Software release not found                  |
| `AuthenticationFailed`  | Invalid or missing API key                  |
| `PermissionDenied`      | Access refused, including missing scope or an uncovered app version |
| `MissingParameter`      | Required parameter not provided             |
| `InvalidParameter`      | Parameter value is invalid                  |
| `ValidationFailed`      | Generic validation failure                  |
| `ServerError`           | Server-side error (5xx)                     |
| `FeatureNotConfigured`  | Feature not enabled for product             |
| `SigningNotConfigured`  | Offline signing not configured              |
| `ParseError`            | Failed to parse response                    |
| `InvalidSignature`      | Cryptographic signature invalid             |
| `FileError`             | File read/write error                       |
| `FileNotFound`          | File not found                              |
| `Unknown`               | Unknown error                               |

---

## Platform Support

| Platform | Compiler                      | Status    |
| -------- | ----------------------------- | --------- |
| Linux    | GCC 9+, Clang 10+             | Supported |
| macOS    | Apple Clang 12+ (ARM & Intel) | Supported |
| Windows  | MSVC 2019+                    | Supported |

### Device Fingerprinting

The SDK automatically generates a stable device fingerprint. The public C++ API still uses the legacy name `device_id` for compatibility:

- **macOS**: IOKit Platform UUID
- **Windows**: Machine GUID from registry
- **Linux**: `/etc/machine-id` or hostname-based fallback

---

---

## Docker

Docker images are provided for testing and building in clean environments.

### Alpine (Recommended)

Smallest image, all dependencies bundled except OpenSSL:

```bash
# Build
docker build -f docker/Dockerfile.alpine -t licenseseat-cpp .

# Run tests
docker run --rm licenseseat-cpp

# Interactive shell
docker run -it --rm licenseseat-cpp sh
```

### Docker Compose

```bash
# Run all unit tests
docker compose -f docker/docker-compose.yml up unit-tests --build

# Run integration tests (requires credentials)
LICENSESEAT_API_KEY=pk_xxx LICENSESEAT_PRODUCT_SLUG=your-product LICENSESEAT_LICENSE_KEY=XXXX-XXXX \
  docker compose -f docker/docker-compose.yml run integration-tests
```

---

## Testing

```bash
cmake -B build -DLICENSESEAT_BUILD_TESTS=ON
cmake --build build
./build/tests/licenseseat_tests
```

```
[==========] 298 tests from 69 test suites ran. (636 ms total)
[  PASSED  ] 298 tests.
```

### Test Suites

The SDK includes comprehensive tests:

| Test Suite           | Tests | Network | Description                                 |
| -------------------- | ----- | ------- | ------------------------------------------- |
| Unit tests           | 298   | No      | Core functionality, parsing, crypto         |
| Crypto stress tests  | 44    | Yes     | Ed25519, Base64, machine-file + legacy-token verification |
| Integration tests    | 48    | Yes     | Full API testing                            |
| Scenario tests       | 38    | Yes     | Real-world workflows (10 scenarios)         |
| Offline workflow     | 4     | Yes     | Manual & automatic offline storage          |

### Running Integration Tests

The integration, crypto stress, and scenario tests require a live LicenseSeat account. Configure credentials via environment variables:

```bash
# Set your credentials
export LICENSESEAT_API_KEY="ls_your_api_key"
export LICENSESEAT_PRODUCT_SLUG="your-product"
export LICENSESEAT_LICENSE_KEY="XXXX-XXXX-XXXX-XXXX"

# Build the tests
cmake -B build -DLICENSESEAT_BUILD_TESTS=ON
cmake --build build

# Run integration tests
./build/tests/integration_test      # 48 tests - Full API coverage
./build/tests/crypto_stress_test    # 44 tests - Crypto, machine files, and legacy offline tokens
./build/tests/scenario_test         # 38 tests - Real-world scenarios
```

### Scenario Test Coverage

The scenario tests validate 10 real-world use cases matching the Swift SDK test coverage:

1. **First app launch & activation** – Fresh install, validation, activation
2. **Returning user** – Cached license, session persistence
3. **Offline mode** – Machine-file restore plus legacy-token compatibility paths
4. **Security** – Fake keys, wrong product, invalid API key, tampered signatures
5. **License persistence** – State consistency during session
6. **Grace period & expiration** – Token expiry handling
7. **Deactivation flow** – Device removal, seat freeing
8. **Re-activation** – Multi-device scenarios, seat limits
9. **Auto-validation** – Background refresh cycles
10. **Event system** – Event subscriptions and callbacks

---

## Project Structure

```
licenseseat-cpp/
├── include/licenseseat/     # Public headers
├── src/                     # Implementation
├── deps/                    # Vendored dependencies
│   ├── nlohmann/           # JSON parser
│   ├── httplib/            # HTTP client
│   └── PicoSHA2/           # SHA-256 (header-only)
├── integrations/
│   ├── unreal/             # Unreal Engine plugin
│   └── juce/               # JUCE/VST integration
├── dist/                    # Distribution builds
│   └── licenseseat_single.hpp  # Single-header (auto-generated)
├── docker/                  # Docker build environments
├── scripts/
│   └── amalgamate.py       # Single-header generator
├── tests/                   # Unit & integration tests
├── demo/                    # ImageTool Pro demo app
└── examples/               # Usage examples
```

---

## License

MIT License – see [LICENSE](LICENSE) for details.

---

## Links

- [LicenseSeat Website](https://licenseseat.com)
- [Documentation](https://licenseseat.com/docs)
- [API Reference](https://licenseseat.com/docs/api)
- [GitHub Issues](https://github.com/licenseseat/licenseseat-cpp/issues)
