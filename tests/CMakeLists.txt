# Tests CMakeLists.txt

find_package(GTest REQUIRED)

# Bundled deps are in deps/ (nlohmann/json.hpp, httplib.h)
# Use CMAKE_CURRENT_LIST_DIR to work correctly when included as subdirectory
set(BUNDLED_DEPS_INCLUDE ${CMAKE_CURRENT_LIST_DIR}/../deps)

# Unit tests
add_executable(licenseseat_tests
    test_result.cpp
    test_license.cpp
    test_client.cpp
    test_json.cpp
    test_http.cpp
    test_crypto.cpp
    test_device.cpp
    test_events.cpp
    test_storage.cpp
    test_special_packaging.cpp
    test_telemetry.cpp
)

target_include_directories(licenseseat_tests SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(licenseseat_tests PRIVATE
    CPPHTTPLIB_OPENSSL_SUPPORT
    LICENSESEAT_TEST_FIXTURE_DIR="${CMAKE_CURRENT_LIST_DIR}/fixtures"
)
target_link_libraries(licenseseat_tests PRIVATE licenseseat::licenseseat GTest::gtest GTest::gtest_main)

if(LICENSESEAT_BUILD_C_API)
    # Exercise the adapter with the existing loopback and signed-file fixtures.
    # The installed C consumer separately tests the actual shared library.
    target_sources(licenseseat_tests PRIVATE ../bindings/c/api.cpp)
    target_include_directories(licenseseat_tests PRIVATE ../bindings/c/include)
    target_compile_definitions(licenseseat_tests PRIVATE LICENSESEAT_C_BUILD LICENSESEAT_TEST_C_API)

    add_executable(licenseseat_c_smoke c-consumer/main.c)
    target_link_libraries(licenseseat_c_smoke PRIVATE licenseseat::licenseseat_c)
    if(WIN32)
        add_custom_command(TARGET licenseseat_c_smoke POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:licenseseat_c>" "$<TARGET_FILE_DIR:licenseseat_c_smoke>")
    endif()
    add_test(NAME CBinding.Consumer COMMAND licenseseat_c_smoke)
endif()

# Register tests with CTest
include(GoogleTest)
gtest_discover_tests(licenseseat_tests)

# Integration tests (live API - run manually)
add_executable(integration_test integration_test.cpp)
target_include_directories(integration_test SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(integration_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(integration_test PRIVATE licenseseat::licenseseat)

# Crypto stress test (offline tokens & Ed25519)
add_executable(crypto_stress_test crypto_stress_test.cpp)
target_include_directories(crypto_stress_test SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(crypto_stress_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(crypto_stress_test PRIVATE licenseseat::licenseseat)

# Telemetry & heartbeat stress test
add_executable(telemetry_stress_test telemetry_stress_test.cpp)
target_include_directories(telemetry_stress_test SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(telemetry_stress_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(telemetry_stress_test PRIVATE licenseseat::licenseseat)

# Scenario tests (real-world use cases)
add_executable(scenario_test scenario_test.cpp)
target_include_directories(scenario_test SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(scenario_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(scenario_test PRIVATE licenseseat::licenseseat)

# Offline workflow test
add_executable(offline_workflow_test offline_workflow_test.cpp)
target_include_directories(offline_workflow_test SYSTEM PRIVATE ${BUNDLED_DEPS_INCLUDE})
target_compile_definitions(offline_workflow_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(offline_workflow_test PRIVATE licenseseat::licenseseat)

option(LICENSESEAT_BUILD_JUCE_TESTS "Build JUCE adapter tests (requires JUCE)" OFF)
if(LICENSESEAT_BUILD_JUCE_TESTS)
    if(NOT TARGET juce::juce_events)
        find_package(JUCE CONFIG REQUIRED)
    endif()
    set(JUCE_ADAPTER_DIR "${CMAKE_CURRENT_LIST_DIR}/../integrations/juce")
    add_executable(licenseseat_juce_tests "${JUCE_ADAPTER_DIR}/Tests/test_juce.cpp")
    target_include_directories(licenseseat_juce_tests PRIVATE
        "${JUCE_ADAPTER_DIR}/Source" "${JUCE_ADAPTER_DIR}/Tests" ${BUNDLED_DEPS_INCLUDE})
    target_compile_definitions(licenseseat_juce_tests PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT
        JUCE_USE_CURL=0 JUCE_MODAL_LOOPS_PERMITTED=1 JUCE_STANDALONE_APPLICATION=1)
    target_link_libraries(licenseseat_juce_tests PRIVATE licenseseat::licenseseat
        juce::juce_events GTest::gtest GTest::gtest_main)
    gtest_discover_tests(licenseseat_juce_tests)
endif()
