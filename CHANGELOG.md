# Changelog

All notable changes to the LicenseSeat C++ SDK will be documented in this file.

## [Unreleased]

## [0.9.1] - 2026-12-29

### Fixed

- A machine file with an expired embedded license now reports `license_expired`
  when the file itself is still in date. An expired file past its grace period
  reports `token_expired`. Inconsistent license data still reports
  `invalid_parameter`. These cases continue to deny access.
- When the file has no displayable signing key ID, the error now points to the
  supported public key and key ID settings instead of a deprecated helper.

## [0.9.0] - 2026-12-27

### Upgrading from 0.8.0

- Rebuild applications and plug-ins against matching 0.9 headers and libraries.
  The layouts of `Config`, `Entitlement`, `ValidationResult` and `Deactivation`
  changed. Shared builds now use ABI 0.9, and the CMake package checks the
  requested major and minor version while the SDK is below 1.0.
- Both [JUCE adapters](integrations/juce/README.md) require the C++17 core and
  OpenSSL. They now use the same device fingerprint. If an existing installation
  used the older Standalone identifier, supply its previous ID in
  `Config::device_id` while migrating to avoid taking another seat.
- Use one adapter per product per host process. Call `restoreAsync()` after
  plug-in scanning and keep work that can block off the audio thread. Use
  `isValid()` for access. A failed recheck can report a transport error, HTTP
  408 or 5xx while the same unexpired grant remains usable. An explicit denial
  clears access. An outage never grants access or extends the deadline.

### Added

- The [Windows C binding](bindings/c/README.md) provides separate x86 and x64
  DLL archives with a C header, import library, VB6 module and Delphi declarations.
  Match the DLL to the calling process. VB6 uses x86. The seven C functions
  cover client creation, activation, validation, deactivation, entitlement
  checks, local machine-file verification and cleanup. The Windows C++ archive
  remains x64.
- `activate_with_details` and `activate_with_details_async` expose the optional
  server error code for one attempt. The original methods remain available.
  The `activation:error` event keeps its message and adds a validated `code`
  when available. Both JUCE adapters provide `activateWithDetailsAsync`.
- Set `Config::software_version` independently of optional telemetry for
  activation, validation, heartbeats and offline-grant requests. Online
  entitlements preserve `minimum_version` and `below_version` when supplied.
- The fourth argument to `checkout_machine_file` requests 0–30 days of grace.
  Zero requests no grace. Omit the argument for the server default.
- The [Python example](examples/python/README.md) calls the native verifier
  locally using a pinned public key.

### Fixed

- A matching deactivation response with HTTP 404 and `activation_not_found`,
  or the legacy `not_found` and `Activation not found.` pair, reports
  `already_deactivated` without inventing an activation ID or timestamp.
  Unrelated or contradictory responses leave the local session intact.
- Clients sharing a per-user cache coordinate writes. A delayed checkout
  cannot replace a newer grant with a longer lifetime or more grace. Reset
  and device release invalidate pending session writes. Use the same SDK
  version in each process sharing the directory and leave the SDK lock
  and reset files in place.
- Restore and offline validation check the requested license and device,
  report offline status and observe both grant and license expiry. Automatic
  refresh uses the plan's default lifetime for machine files and optional
  legacy tokens.
- A server denial received during an offline callback takes precedence over
  a pending success. A later successful validation can supersede an unwritable
  older denial for that session and device. A fresh process still honors the
  persisted decision.
- License-state errors including `not_started` now recognize current and
  legacy spellings. Version denials map to `PermissionDenied`, HTTP 408 to
  `ConnectionTimeout` and TLS failures to `SSLError`.
- The single-header build handles GCC linkage warnings. The native examples
  validate access after activation. SynthDemo can build without GoogleTest
  and run when no audio device is available.

## [0.8.0] - 2026-11-06

### Added

- `crypto::machine_file_key_id()` reads the signing-key identifier (`kid`) from any
  machine-file certificate, including one imported by hand, so the explicit-key path
  (`fetch_signing_key(kid)` then `verify_machine_file(mf, key)`) no longer needs the
  private `crypto::internal::extract_machine_file_key_id()`, which remains as an alias.
  The `kid` is untrusted selection data, not a trust anchor. It is a function rather
  than a `MachineFile` field so the struct layout, and the binary interface, stay
  unchanged (#30).
- `events::MACHINE_FILE_SIGNING_KEY_UNPINNED` (`machineFile:signingKeyUnpinned`):
  `checkout_machine_file()` emits it when offline fallback is enabled but no
  `Config::signing_public_key` is pinned. The payload carries the certificate's `kid`
  and the `publicKey` to pin, so the gap is visible during online provisioning rather
  than at the first offline cold start (#29).

### Changed

- An unpinned offline cold start now reports `no_public_key` for cached machine files
  (previously `missing_parameter`), matching the offline-token path, and
  `restore_license()` messages include the cause. Verification errors keep the
  `Public key required for machine file verification` prefix and now name the
  certificate's key id and the exact `GET <api_url>/signing_keys/<kid>` to pin, or the
  `signing_key_id` mismatch when a pinned key does not match the certificate (#29).
- Decision recorded for #29: keys fetched online stay process-local and keys on disk are
  never trusted. Persisting a fetched key in the cache (trust on first use) would let
  anyone who can write the cache directory plant a key and a self-signed machine file
  together. A restore-time fetch would only help when the API is partly reachable: the
  health check fails while the key endpoint answers, or the health check succeeds but
  validation then times out or fails in transport. It never helps on a genuinely offline
  start, which is the case machine files exist for. In the partial cases an explicit
  `fetch_signing_key()` already recovers for the running process. Pinning
  `signing_public_key` remains the offline trust anchor.

### Security

- An authoritative server denial (`version_not_entitled`, `not_entitled`,
  `product_mismatch`, `floating_not_implemented`, `named_user_not_implemented`, any
  letter case, returned either as `200 valid:false` or as an HTTP error) is now
  persisted as the current decision. A later outage or an offline relaunch no longer
  falls back to the cached machine file or offline token and re-grants the license.
  The offline artifacts are kept (a denial is not a revocation); the next successful
  online validation clears the denial. Revocation still purges, and transport
  failures without a recorded denial keep their existing fallback. Matches
  licenseseat-swift #26.
- The denial also holds when it cannot be written to disk: it is latched in memory
  until an online validation succeeds, no new machine file or offline token is
  stored behind an unpersisted denial, and the offline artifacts are retired when
  they can be. A denial recorded while offline verification is in flight (from an
  event handler or another thread) wins over that verification's result.
  Known limitation: if the cache can neither record the denial nor delete the
  artifacts, the denial lasts only until the process exits; a relaunch on that
  cache can grant offline again until the next online check. Offline grants stay
  fail-open on storage errors on purpose, so a full disk or a read-only cache
  folder never locks a licensed user out while offline.
- Reject a zero-width validity window (`nbf == exp`) in machine files and offline tokens.
  Windows are half-open `[nbf, exp)`, so such a grant is never valid; the machine-file
  check previously let one through for its grace period. Matches the Swift and Rust SDKs
  and the server (#34).
- Legacy offline tokens are now bound to `Config::product_slug`. One organization key
  signs tokens for all of its products, so a valid token for another product on the
  same device could previously restore this product offline. `verify_offline_token()`
  returns `InvalidParameter` and cached restores report `product_mismatch`, as machine
  files already did (#35).

## [0.7.0] - 2026-09-05

### Changed

- `Activation::id()` and `Deactivation::activation_id` are now `std::string`.
  Update integer variables and remove `std::to_string` calls around these values.
  Hosted UUIDs and positive integer IDs from self-hosted engines are accepted.
- Offline startup explicitly requires application-pinned signing keys, an enabled
  fallback policy, a positive offline duration and persistent storage. Untrusted
  local key files do not establish signing authority.

### Fixed

- Accept UUID activation and deactivation responses without weakening identifier checks.
- Save the activated local device's session identity so a fresh client can restore
  a verified cached machine file without a preceding online validation call.
- Correct automatic offline, imported certificate, signing-key and JUCE dependency examples.

## [0.6.1] - 2026-08-26

### Fixed

- The WebAssembly demo no longer takes the whole page down when the browser
  refuses a WebGL context. `InitWindow()` only warns when its platform backend
  fails, so the demo went on to call `BeginDrawing()`, which writes the identity
  matrix through rlgl's still-NULL current-matrix pointer: the store lands on
  address zero and Emscripten aborts the module with "The application has
  corrupted its heap memory area (address zero)!". Reported on Chromium/Linux,
  where a missing or blocklisted GPU is common. The demo now checks
  `IsWindowReady()`, tells the embedding page through `Module.onDemoUnsupported`,
  and exits before touching graphics or audio.
- The standalone `synthdemo.html` shell explains that the browser cannot run the
  demo instead of leaving a permanent spinner.

### Changed

- Pinned raylib and raygui to exact commits, and made the raylib web-backend
  patch idempotent, so the shipped WASM bundle rebuilds reproducibly instead of
  tracking whatever `master` happened to be that day.

## [0.6.0] - 2026-08-10

### Security

- Hardened URL, request, response, JSON, identifier, timestamp, and offline-artifact validation with explicit size and complexity bounds.
- Bound offline tokens and machine files to the requested license and local fingerprint, and made unsupported or inconsistent signed claims fail closed.
- Replaced the legacy vendored Ed25519 implementation with OpenSSL EVP verification and strict canonical Base64 handling.
- Upgraded the vendored HTTP transport from cpp-httplib 0.15.3 to 0.52.0, which includes fixes for published client-side credential-leakage, TLS-verification, response-parsing, and denial-of-service advisories.
- Upgraded nlohmann/json to 3.12.0 and added exact source hashes, upstream commit provenance, and fail-closed OSV checks for all vendored dependencies.
- Hardened file persistence against symlink attacks, partial writes, unbounded reads, unsafe names, and concurrent snapshot corruption.
- Pinned CI and release actions to immutable commits and added release checksums and signed build-provenance attestations.
- Made offline authorization fail closed by default: both an explicit fallback mode and a positive bounded grace period are now required, and disabled clients no longer fetch or refresh offline credentials.

### Changed

- Unified event subscription ownership and strengthened client timer, callback, and teardown concurrency behavior.
- Aligned the JUCE and Unreal integrations with the same secret-safe request and response-binding rules as the core SDK.

## [0.4.0] - 2026-02-09

### Added

- **Telemetry**: Collect 16 anonymous platform fields (up from 7) sent alongside API requests:
  - `sdk_name`, `sdk_version` -- SDK identification
  - `os_name`, `os_version`, `platform` -- Operating system
  - `device_model`, `device_type`, `architecture` -- Hardware
  - `cpu_cores`, `memory_gb` -- System resources
  - `locale`, `language`, `timezone` -- Locale and region
  - `screen_resolution` -- Display
  - `app_version`, `app_build` -- User-provided application version
- **Heartbeat**: New `heartbeat()` and `heartbeat_async()` methods to signal active device usage
- **Auto-heartbeat timer**: `start_heartbeat()` / `stop_heartbeat()` for periodic background heartbeats
- **Heartbeat config**: `heartbeat_interval` option (default 300 seconds, 0 to disable)
- **Heartbeat events**: `heartbeat:success` and `heartbeat:error` event callbacks
- **Telemetry config**: `app_version` and `app_build` config options for user-provided version info
- Heartbeats are also sent automatically during auto-validation cycles

## [0.3.0] - 2026-01-21

### Added

- Initial public release with activation, validation, deactivation, offline tokens, auto-validation, and event system
