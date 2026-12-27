# LicenseSeat JUCE integration

These adapters expose JUCE-friendly types and message-thread callbacks while delegating all protocol, HTTP, JSON, storage, and cryptographic work to the hardened LicenseSeat C++ client.

Both headers require the core `licenseseat::licenseseat` target and OpenSSL. The class name `LicenseSeatJuceStandalone` is retained for source compatibility; it is no longer a separate JUCE-only protocol implementation. Maintaining a second security boundary without strict JSON parsing, bounded responses, redirect control, and authenticated offline verification was not safe.

## Requirements

- C++17
- JUCE 6.1 or newer
- LicenseSeat C++ SDK
- OpenSSL, as required by the core SDK

Use `LicenseSeatJuce` for new plug-ins. Start with a JUCE target that provides
`JuceHeader.h` and the `juce_events` module. Replace `MyPlugin` and the SDK
path below. Keep all three adapter headers together.

```cmake
set(LICENSESEAT_BUILD_TESTS OFF)
set(LICENSESEAT_BUILD_EXAMPLES OFF)
add_subdirectory(path/to/licenseseat-cpp)
target_include_directories(MyPlugin PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/path/to/licenseseat-cpp/integrations/juce/Source")
target_link_libraries(MyPlugin PRIVATE licenseseat::licenseseat)
```

## Restore at startup

Give both adapters the same `licenseseat::Config`, per-user writable directory
and product. Use a publishable key scoped to that product. Enable offline
access only when your product policy permits it.

```cpp
#include "LicenseSeatJuce.h"

licenseseat::Config config;
config.api_key = "YOUR_PUBLISHABLE_KEY";
config.product_slug = "your-product";
config.storage_path = userDataDirectory.getFullPathName().toStdString();
config.storage_prefix = "my_product";
config.signing_key_id = "YOUR_SIGNING_KEY_ID";
config.signing_public_key = "YOUR_ED25519_PUBLIC_KEY";
config.max_offline_days = 7;
config.offline_fallback_mode = licenseseat::OfflineFallbackMode::NetworkOnly;
auto license = std::make_shared<LicenseSeatJuce>(config);
license->restoreAsync([](bool restored, const juce::String& message) {
    // Update the UI on the message thread. Offer activation if needed.
});
```

Keep one adapter alive per product per process. Let multiple plug-in instances
share it. Avoid prompts and network requests during discovery or host scanning.
Start restore when the user opens the UI or once the host has finished loading.
An empty, mismatched or unverified cache never grants access. Restore checks
online when possible. Offline restore needs a verified, current signed grant.

`restoreAsync`, `validateAsync`, `activateAsync`, `activateWithDetailsAsync` and `deactivateAsync` use the
core client's managed workers. Queued JUCE callbacks are suppressed after the
adapter is destroyed. Keep adapter creation and destruction off the audio thread.
The owner must keep the adapter alive while an audio callback reads `isValid()`.
That method reads the cached deadline and the system clock for expiring grants.
It performs no network, disk, allocation or mutex operations.

The result callback reports whether the latest check succeeded. A transport
outage, HTTP 408 or HTTP 5xx can leave `isValid()` true for an already verified
session using the same key. This never extends a signed offline deadline or
license expiry and never creates a grant. A server denial, including one in a
successful HTTP response, clears access. Display a retry state for outages.
Avoid silence or abrupt audio changes on a failed network check.

### Multiple tracks and a shared per-user cache

Create the adapter on a control thread after scanning. Give every instance
of this product in the process a reference to that same adapter. For example,
the host-side owner can create a session once and pass it to each track.

```cpp
struct TrackAccess {
    const LicenseSeatJuce& session; // The owner outlives every audio callback.
    bool licensed() const noexcept { return session.isValid(); }
};
```

Use the same application-private **local** directory, product-specific
`storage_prefix`, fingerprint policy and trusted signing key in each host
or bridge process. Keep a separate directory or prefix for other products
and accounts. Reusing an installation should reuse its device seat.
An empty cache calls for user activation. A newly loaded track should reuse
its session without activating again. Opening the editor is a good place
to offer activation. Closing a track or quitting the host should release
its reference. Reserve `deactivateAsync` for an explicit device release.

On the processing path read only the pre-existing gate. Finish all callbacks
before tearing down the shared owner. Keep construction, destruction, UI,
disk access and network work on non-audio threads. Check the target's
64-bit atomic and clock behavior against your real-time constraints.

Use `restoreAsync` on a later launch. An online activation callback confirms
the online check. Before advertising offline availability, a core-client
integration can await `checkout_machine_file` on a worker and check its result
or listen for `machineFile:ready`. A perpetual license still needs a current
signed file. The signed window, configured local maximum and any earlier
license expiry bound offline access.

During refresh the C++ client coordinates cache commits for the same prefix.
It compares verified issue times, so an older delayed response cannot undo
a newer signed grant. A new checkout may shorten the lifetime or remove
grace. When two different grants overlap in the same signed second, the
client retains the completed write and reports the superseded checkout as
`ErrorCode::ValidationFailed`. Restore the current session before retrying.
A failed cache write reports `FileError`. Keep the old snapshot intact.

Leave the small `.lock` and `.reset` files in place. The former coordinates
writers and the latter records local session invalidation. Neither stores
credentials. Use the same SDK version in all writers and let the SDK manage
these files. A separate process may still hold a previously verified session
in memory. Revalidate each running host after a seat change. An offline host
cannot learn of a remote release until it reconnects.

### Migrating device identity

Both adapters default to the core fingerprint. Older compatibility adapters
derived a different ID from the computer name and network hardware. Existing
installations should pass their previous ID via `config.device_id` while migrating
or release the old activation before activating under the new ID. Changing
identity without a migration can use another seat. New installations can omit
the override. Use the same ID across every format for that machine.

## Activation refusals

Use the detailed callback when the UI needs to distinguish a device limit from a
publisher limit. The callback runs on the JUCE message thread.

```cpp
license->activateWithDetailsAsync(
    key, [](bool success, const juce::String& message, const juce::String& apiErrorCode) {
        if (success)
            return;
        if (apiErrorCode == "organization_limit_reached") {
            // Ask the user to contact the software publisher.
        } else if (apiErrorCode == "seat_limit_exceeded") {
            // All seats on this license are in use.
        } else {
            // Handle a generic refusal, unavailable code or failed validation.
        }
    });
```

Only the activation response supplies this code. It stays empty when activation
succeeds and the subsequent validation fails. Keep using `isValid()` for access.

## Compatibility adapter

Existing code using `LicenseSeatJuceStandalone` can keep its JUCE-facing result types:

```cpp
#include "LicenseSeatJuceStandalone.h"

LicenseSeatJuceStandalone::Config config;
config.apiKey = "YOUR_PUBLISHABLE_KEY";
config.productSlug = "your-product";
config.storagePath = userDataDirectory.getFullPathName();
config.offlinePublicKeyBase64 = "YOUR_ED25519_PUBLIC_KEY";
config.maxOfflineDays = 30;

LicenseSeatJuceStandalone license(config);

license.validateAsync(key, [](const auto& result)
{
    if (!result.valid)
        juce::Logger::writeToLog(result.reason);
});
```

The compatibility adapter supports:

- `restoreAsync` with the same `ValidationResult` callback as `validateAsync`
- `validateAsync` / `validate`
- `activateAsync` / `activate`
- `activateWithDetailsAsync` / `activateWithDetails` return the existing activation
  result in `details.result` and a possibly empty `details.apiErrorCode`. The async
  callback receives `const LicenseSeatJuceStandalone::ActivationDetails&`.
- `deactivateAsync`
- `checkEntitlementAsync`
- cached `isValid`, `getLicenseKey`, and `getCachedResult`
- core-backed secure storage and offline verification when configured

## Security requirements

- Production API URLs must use HTTPS. Plain HTTP is accepted only for loopback development when `allowInsecureLoopback` is explicitly enabled.
- Never log or place license keys or API keys in URLs. The core client sends license keys in bounded JSON request bodies.
- Do not perform synchronous validation or activation on the audio or message thread.
- Keep TLS verification enabled. The adapters do not expose an option to disable it for remote hosts.
- Use an application-private, user-writable directory for `storagePath`; the core storage layer applies owner-only permissions and rejects symlinks.
- Treat `isValid()` as cached authorization state. It performs no network refresh by itself.

## Lifetime behavior

The adapters use shared operation state instead of detached threads that capture raw owner pointers. Destruction marks the state as shutting down, prevents new work, and suppresses callbacks already queued for the JUCE message thread. The core client safely drains or reaps in-flight work, including destruction initiated by one of its own callbacks.

## Adapter tests

With JUCE and GoogleTest available through CMake, configure the SDK separately
with `LICENSESEAT_BUILD_TESTS=ON`
and `LICENSESEAT_BUILD_JUCE_TESTS=ON`. Build the `licenseseat_juce_tests` target
and run it locally. These tests use an ephemeral loopback server and a disposable
cache directory. No production key is required.
