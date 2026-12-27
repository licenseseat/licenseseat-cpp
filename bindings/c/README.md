# LicenseSeat Windows C DLL

Select the archive by **process architecture**. VB6 and 32-bit Delphi use
`licenseseat-c-windows-x86.zip`, including on 64-bit Windows. A 64-bit Delphi
application uses `licenseseat-c-windows-x64.zip`.

Verify the release checksum and copy `bin/licenseseat_c.dll` next to the executable
in a trusted application directory. Keep the license notices with your distribution.
The release DLL links the SDK, OpenSSL and the MSVC runtime statically. It needs
only Windows system libraries. Rebuild or update the DLL when those bundled
dependencies receive fixes.

The archive contains `include/licenseseat/licenseseat.h`, the import library
`lib/licenseseat_c.lib` and two declaration files under `share/licenseseat-c`.
Import `LicenseSeat.bas` in VB6 or add `LicenseSeat.pas` to a Delphi project.

## Calling from a Windows application

Generate a printable ASCII installation ID of 8–255 bytes once and persist it
privately. Use that same fingerprint for activation, validation, release and
machine-file provisioning. Initialization accepts shorter IDs, but machine-file
verification requires at least eight bytes.
Run the synchronous network calls away from the UI thread.

Initialize one empty handle per installation session. Activate on explicit
first use. Validate on launch and again when fresh authorization is required.
Only a successful validation enables online entitlement checks. Deactivate only
when the user asks to release that seat. Free the handle on normal shutdown.

For example, this VB6 function checks an already activated installation.

```vb
Public Function CanExport(ByVal ApiKey As String, ByVal DeviceId As String, _
                          ByVal LicenseKey As String) As Boolean
    Const Product As String = "my-product"
    Const Feature As String = "export"
    Dim Client As Long
    If LSInit(Client, ApiKey, Len(ApiKey), Product, Len(Product), _
              DeviceId, Len(DeviceId)) <> LICENSESEAT_OK Then Exit Function
    If LSValidate(Client, LicenseKey, Len(LicenseKey)) = LICENSESEAT_OK Then
        CanExport = (LSCheckEntitlement(Client, Feature, Len(Feature)) = LICENSESEAT_OK)
    End If
    LSFree Client
End Function
```

In Delphi use `Pointer` for the handle on both architectures. Pass an
`AnsiString` as `PAnsiChar(Value), Length(Value)`. For example, with the
`LicenseSeat` unit in scope, validate a previously activated key as follows.

```pascal
function CanUse(const ApiKey, Product, DeviceId, LicenseKey: AnsiString): Boolean;
var
  Client: Pointer;
begin
  Result := False;
  Client := nil;
  if LSInit(Client, PAnsiChar(ApiKey), Length(ApiKey), PAnsiChar(Product),
            Length(Product), PAnsiChar(DeviceId), Length(DeviceId)) <> LICENSESEAT_OK then Exit;
  try
    Result := LSValidate(Client, PAnsiChar(LicenseKey), Length(LicenseKey)) = LICENSESEAT_OK;
  finally
    LSFree(Client);
  end;
end;
```

## ABI and ownership

The seven exports use C linkage and undecorated names. Win32 uses `stdcall`.
Win64 uses the native x64 calling convention. Every length and result is a
signed 32-bit integer. Text is borrowed for the duration of a call. Pass the
exact number of readable bytes, excluding any terminator. Use printable ASCII
with no embedded NUL or blank-only values. The certificate also accepts CR and
LF. VB6 converts strings to ANSI for the declarations. For these ASCII values,
`Len` gives the byte count.

| Export | Inputs and behavior |
| --- | --- |
| `licenseseat_init` | Address of a null handle, publishable API key (1–4096 bytes, no spaces), product slug (1–100), fingerprint (1–255). Copies all three strings. |
| `licenseseat_activate` | Handle and license key (1–512 bytes). Assigns a seat. |
| `licenseseat_validate` | Handle and license key. Success requires a positive server decision. |
| `licenseseat_deactivate` | Handle and license key. The SDK also accepts an unambiguous already-removed seat. |
| `licenseseat_check_entitlement` | Handle and feature key (1–512 bytes). Checks the current validated license and entitlement expiry. |
| `licenseseat_verify_machine_file` | Certificate (1–262144 bytes), product, fingerprint, license key, pinned public key (1–512 bytes) and maximum offline days (1–36500). No client or API key required. |
| `licenseseat_free` | Address of the owning handle. Returns void, releases local resources and clears the slot. Safe to repeat on the cleared slot. |

A client uses HTTPS with certificate checks, in-memory state, no optional
telemetry and no periodic background checks. Calls on one handle serialize.
A new activation, any deactivation attempt or a failed validation closes the
entitlement gate until a fresh successful validation. Always wait for calls
to finish before freeing the client or unloading the DLL. Never pass a freed
handle, reuse a live output slot or release DLL memory with the host allocator.

**Only zero means success.** All other values deny access. The API returns
no exception objects, error strings or buffers requiring a second allocator.

| Value | Meaning |
| --- | --- |
| 0 | Operation succeeded. Check validation separately from activation. |
| 1 | Denied, inactive feature or failed local verification |
| 2 | Invalid input |
| 3 | Network, timeout or TLS failure |
| 4 | Server failure |
| 5 | Authentication failed |
| 6 | Seat limit reached |
| 7 | Device already activated. Validate before granting access. |
| 8 | Invalid or inconsistent response |
| 9 | Internal failure |

## Offline-only verification

Request the machine file for the target installation with the license included.
Pass the complete certificate text from `data.attributes.certificate`. Obtain
the expected license key and fingerprint separately. Pin the product and raw
32-byte signing public key encoded in Base64 through a trusted distribution
channel. Never trust a key or expected identity supplied with an untrusted file.

The local verifier checks the signed grant, expected identity, active license,
time window and maximum age. It performs no requests and grants no online
entitlements. Check on startup and before protected work. The host must track
clock rollback and any explicit server denial. Never use a machine file to
override a denial. Offline verification cannot discover a new remote revocation.

## Building and consuming the library

The C binding is optional and separate from the C++ single-header distribution.
With CMake and OpenSSL available, build and install the binding from source.

```sh
cmake -S . -B build -DLICENSESEAT_BUILD_C_API=ON -DLICENSESEAT_BUILD_TESTS=OFF -DLICENSESEAT_BUILD_EXAMPLES=OFF
cmake --build build --config Release --target licenseseat_c
cmake --install build --config Release --component CBinding --prefix package
```

A local build may require the matching OpenSSL runtime. For the self-contained
Windows archive, use Visual Studio 2022 with the x86/x64 C++ tools and the
repository's pinned vcpkg checkout in `vcpkg/`. Run
`python scripts/build-windows-c.py x86` or `python scripts/build-windows-c.py x64`.
The script checks architecture, exports and runtime dependencies and runs a
C application against the unpacked archive.

CMake consumers can set `CMAKE_PREFIX_PATH` to the installation root and use
the imported target in a C-only project.

```cmake
find_package(licenseseatC CONFIG REQUIRED)
target_link_libraries(myapp PRIVATE licenseseat::licenseseat_c)
```
