/* Compile as C, including in Release builds. Never send a request. */
#include <licenseseat/licenseseat.h>
#include <stddef.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define TEXT(literal) (literal), (int32_t)(sizeof(literal) - 1)

int main(void) {
    licenseseat_client* client = NULL;
    const char product[] = {'a', 'p', 'p'};
    int i;
    CHECK(sizeof(int32_t) == 4);
    CHECK(licenseseat_init(NULL, TEXT("key"), TEXT("app"), TEXT("device")) ==
          LICENSESEAT_INVALID_INPUT);
    CHECK(licenseseat_init(&client, "x", -1, TEXT("app"), TEXT("device")) ==
          LICENSESEAT_INVALID_INPUT);
    CHECK(licenseseat_init(&client, TEXT("key"), TEXT("a\0b"), TEXT("device")) ==
          LICENSESEAT_INVALID_INPUT);
    CHECK(licenseseat_init(&client, TEXT("key"), TEXT("app"), "x", INT32_MAX) ==
          LICENSESEAT_INVALID_INPUT);
    CHECK(client == NULL);
    for (i = 0; i < 32; ++i) {
        CHECK(licenseseat_init(&client, TEXT("key"), product, 3, TEXT("device")) ==
              LICENSESEAT_OK);
        CHECK(client != NULL);
        CHECK(licenseseat_init(&client, TEXT("key"), product, 3, TEXT("device")) ==
              LICENSESEAT_INVALID_INPUT);
        CHECK(licenseseat_activate(client, NULL, 1) == LICENSESEAT_INVALID_INPUT);
        CHECK(licenseseat_validate(client, "x", 0) == LICENSESEAT_INVALID_INPUT);
        CHECK(licenseseat_deactivate(client, TEXT("bad\nkey")) == LICENSESEAT_INVALID_INPUT);
        CHECK(licenseseat_check_entitlement(client, TEXT("export")) == LICENSESEAT_DENIED);
        licenseseat_free(&client);
        CHECK(client == NULL);
        licenseseat_free(&client);
    }
    licenseseat_free(NULL);
    CHECK(licenseseat_validate(NULL, TEXT("key")) == LICENSESEAT_INVALID_INPUT);
    CHECK(licenseseat_verify_machine_file(TEXT("invalid"), TEXT("app"), TEXT("device"),
          TEXT("key"), TEXT("public"), 1) == LICENSESEAT_DENIED);
    CHECK(licenseseat_verify_machine_file("x", INT32_MAX, TEXT("app"), TEXT("device"),
          TEXT("key"), TEXT("public"), 1) == LICENSESEAT_INVALID_INPUT);
    return 0;
}
