# Offline machine-file checks from Python

Use the C++ SDK to verify an existing machine file on an installation without a
network connection. This example requires Python 3.8 or later and the C++
SDK's usual build dependencies. It is an application integration example. No
Python package or Python implementation of the signature format is required.

## Build and package

From the repository root, run

```sh
cmake -S . -B build -DLICENSESEAT_BUILD_EXAMPLES=ON -DLICENSESEAT_BUILD_TESTS=OFF
cmake --build build --config Release --target licenseseat_verify_machine_file
```

Package the resulting executable from `build/examples` (or its `Release`
subdirectory) next to `verify_license.py` in a trusted, app-owned directory.
Include its runtime libraries. Build for each target OS and architecture and
apply your usual application signing and file permissions. An untrusted user
who can replace the verifier can also replace its decision.

## Provision the target

1. Generate a random installation ID once. Keep it in private persistent app
   storage. Use the same ID as the activation fingerprint on every launch.
2. On a connected system, activate the target, then request
   `POST /api/v1/products/{slug}/licenses/machine-file` for the same key and
   fingerprint with `"include": ["license"]`. Transfer the complete certificate
   text in `data.attributes.certificate` to the target. Bound the file read to
   256 KiB. Protect the license key separately.
3. Ship the expected product slug and the trusted signing public key with the
   app. Pin the base64-encoded raw public key obtained from the authenticated
   distribution process. Do not copy the expected identity or key from the
   certificate or a customer-supplied configuration file.
4. Check the grant on startup and before protected work. The example accepts
   only a positive integer age limit between 1 and 36,500 days. Your app can
   enforce a shorter policy than the signed expiry and grace period.

```python
from verify_license import verify_machine_file

def offline_access(certificate, installation, policy):
    if installation.server_denied or installation.clock_rolled_back:
        return False
    return verify_machine_file(
        certificate=certificate,
        product_slug=policy.product_slug,
        fingerprint=installation.stable_id,
        license_key=installation.license_key,
        signing_public_key=policy.signing_public_key,
        max_offline_days=policy.max_offline_days,
    )
```

The Python module sends the request on a private stdin pipe. It accepts only
a successful exit. The helper prints no keys or diagnostics, makes no network
requests and uses no persistent SDK store. It checks the signature, target
identity, product, included active license, time window and application age limit.
Malformed input, missing files, verifier failures and timeouts all deny access.

This single check cannot discover remote revocation, reconcile refreshes,
persist a clock rollback watermark or decide which features or application
versions a user can run. Persist the last trusted time and any explicit server
denial in the host app. Never retry a rejected online check through this helper.
Require a fresh successful check before lifting a denial. Renew and transfer the
machine file before the earliest applicable deadline. For an online application
that needs automatic refresh and restoration, use the SDK client lifecycle.
