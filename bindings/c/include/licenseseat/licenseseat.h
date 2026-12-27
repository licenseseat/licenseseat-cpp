#ifndef LICENSESEAT_C_H
#define LICENSESEAT_C_H

#include <stdint.h>

#if defined(_WIN32)
#define LICENSESEAT_CALL __stdcall
#if defined(LICENSESEAT_C_BUILD)
/* The module definition file exports only the undecorated names. */
#define LICENSESEAT_C_API
#else
#define LICENSESEAT_C_API __declspec(dllimport)
#endif
#else
#define LICENSESEAT_CALL
#define LICENSESEAT_C_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
#define LICENSESEAT_NOEXCEPT noexcept
extern "C" {
#else
#define LICENSESEAT_NOEXCEPT
#endif

typedef struct licenseseat_client licenseseat_client;

/* Fixed ABI values, independent of the C++ ErrorCode enum. Only zero succeeds. */
#define LICENSESEAT_OK 0
#define LICENSESEAT_DENIED 1
#define LICENSESEAT_INVALID_INPUT 2
#define LICENSESEAT_NETWORK_ERROR 3
#define LICENSESEAT_SERVER_ERROR 4
#define LICENSESEAT_AUTH_ERROR 5
#define LICENSESEAT_SEAT_LIMIT 6
#define LICENSESEAT_ALREADY_ACTIVATED 7
#define LICENSESEAT_INVALID_RESPONSE 8
#define LICENSESEAT_INTERNAL_ERROR 9

/* Each input is caller-owned for one call. Provide the exact byte length,
 * excluding any terminator. Identifiers use printable ASCII. No embedded NULs.
 * Initialize *out to NULL. The client copies its configuration. */
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_init(
    licenseseat_client** out, const char* api_key, int32_t api_key_bytes,
    const char* product, int32_t product_bytes,
    const char* fingerprint, int32_t fingerprint_bytes) LICENSESEAT_NOEXCEPT;

/* Synchronous. Use a stable installation fingerprint. An activation assigns a
 * seat. Validate successfully before granting access or checking entitlements. */
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_activate(
    licenseseat_client* client, const char* key, int32_t key_bytes) LICENSESEAT_NOEXCEPT;
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_validate(
    licenseseat_client* client, const char* key, int32_t key_bytes) LICENSESEAT_NOEXCEPT;
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_deactivate(
    licenseseat_client* client, const char* key, int32_t key_bytes) LICENSESEAT_NOEXCEPT;
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_check_entitlement(
    licenseseat_client* client, const char* feature, int32_t feature_bytes) LICENSESEAT_NOEXCEPT;

/* Strictly local, independent of any client. Supply expected identity and
 * the trusted base64 public key separately from the certificate. */
LICENSESEAT_C_API int32_t LICENSESEAT_CALL licenseseat_verify_machine_file(
    const char* certificate, int32_t certificate_bytes,
    const char* product, int32_t product_bytes,
    const char* fingerprint, int32_t fingerprint_bytes,
    const char* key, int32_t key_bytes,
    const char* public_key, int32_t public_key_bytes,
    int32_t max_offline_days) LICENSESEAT_NOEXCEPT;

/* Wait for all calls to finish, then pass the address of the original slot.
 * Clears the slot. A null slot is safe. Freeing a client never releases a seat. */
LICENSESEAT_C_API void LICENSESEAT_CALL licenseseat_free(
    licenseseat_client** slot) LICENSESEAT_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#undef LICENSESEAT_NOEXCEPT
#endif
