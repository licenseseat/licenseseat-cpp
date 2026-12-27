cmake_minimum_required(VERSION 3.14)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW) # Allow an explicit static MSVC runtime for the C DLL.
endif()

project(licenseseat
    VERSION 0.9.0
    DESCRIPTION "C++ SDK for LicenseSeat licensing API"
    HOMEPAGE_URL "https://github.com/licenseseat/licenseseat-cpp"
    LANGUAGES CXX C
)

# Require C++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile commands for clang-tidy
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Options
option(LICENSESEAT_BUILD_TESTS "Build tests" ON)
option(LICENSESEAT_BUILD_EXAMPLES "Build examples" ON)
option(LICENSESEAT_BUILD_C_API "Build the shared C binding" OFF)
option(LICENSESEAT_ENABLE_CLANG_TIDY "Enable clang-tidy" OFF)

# Compiler warnings
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(
        -Wall
        -Wextra
        -Wpedantic
        -Werror
        -Wno-unused-parameter
    )
elseif(MSVC)
    add_compile_options(/W4 /WX /wd4100)
endif()

# clang-tidy integration
if(LICENSESEAT_ENABLE_CLANG_TIDY)
    find_program(CLANG_TIDY_EXE
        NAMES clang-tidy clang-tidy-21 clang-tidy-20 clang-tidy-19
        HINTS /opt/homebrew/opt/llvm/bin
    )
    if(CLANG_TIDY_EXE)
        message(STATUS "clang-tidy found: ${CLANG_TIDY_EXE}")
        set(CMAKE_CXX_CLANG_TIDY "${CLANG_TIDY_EXE}")
    else()
        message(WARNING "clang-tidy not found, linting disabled")
    endif()
endif()

# OpenSSL is the only external dependency (for HTTPS, Ed25519 verification,
# and machine-file AES-GCM)
find_package(OpenSSL REQUIRED)

# JSON and HTTP are pinned, audited, and bundled. nlohmann/json is part of the
# public header surface, so its exact bundled headers are also installed.

# Main library sources
set(LICENSESEAT_SOURCES
    src/client.cpp
    src/http.cpp
    src/device.cpp
    src/storage.cpp
    src/crypto.cpp
    src/telemetry.cpp
)

add_library(licenseseat ${LICENSESEAT_SOURCES})

add_library(licenseseat::licenseseat ALIAS licenseseat)

target_include_directories(licenseseat
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/deps>
        $<INSTALL_INTERFACE:include>
)

# Bundled third-party headers are audited and pinned separately; do not make
# compiler-version-specific warnings in those headers fail consumer builds.
target_include_directories(licenseseat SYSTEM PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/deps)

# Compile definitions for HTTPS support via cpp-httplib
target_compile_definitions(licenseseat
    PRIVATE
        CPPHTTPLIB_OPENSSL_SUPPORT
        $<$<CXX_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>
)

# Link libraries (only OpenSSL - JSON and HTTP are header-only bundled deps)
target_link_libraries(licenseseat
    PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
)

# Platform-specific libraries for device identification
if(APPLE)
    target_link_libraries(licenseseat PRIVATE
        "-framework CoreFoundation"
        "-framework IOKit"
        "-framework CoreGraphics"
        "-framework Security"
    )
endif()

# Public value types may change layout between 0.x minor releases.
set(LICENSESEAT_ABI_VERSION "${PROJECT_VERSION_MAJOR}")
set(LICENSESEAT_PACKAGE_COMPATIBILITY SameMajorVersion)
if(PROJECT_VERSION_MAJOR EQUAL 0)
    set(LICENSESEAT_ABI_VERSION "0.${PROJECT_VERSION_MINOR}")
    set(LICENSESEAT_PACKAGE_COMPATIBILITY SameMinorVersion)
endif()
set_target_properties(licenseseat PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${LICENSESEAT_ABI_VERSION}
    PUBLIC_HEADER "include/licenseseat/licenseseat.hpp"
)

include(GNUInstallDirs)
if(LICENSESEAT_BUILD_C_API)
    set_target_properties(licenseseat PROPERTIES POSITION_INDEPENDENT_CODE ON)
    add_subdirectory(bindings/c)
endif()

# Tests
if(LICENSESEAT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Examples
if(LICENSESEAT_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# Installation
include(CMakePackageConfigHelpers)

install(TARGETS licenseseat
    EXPORT licenseseatTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/licenseseat
)

install(DIRECTORY include/licenseseat
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(DIRECTORY deps/nlohmann
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT licenseseatTargets
    FILE licenseseatTargets.cmake
    NAMESPACE licenseseat::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/licenseseat
)

# Generate config file
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/licenseseatConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/licenseseatConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/licenseseat
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/licenseseatConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY ${LICENSESEAT_PACKAGE_COMPATIBILITY}
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/licenseseatConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/licenseseatConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/licenseseat
)

# CPack configuration
set(CPACK_PACKAGE_NAME "licenseseat")
set(CPACK_PACKAGE_VENDOR "LicenseSeat")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "C++ SDK for LicenseSeat licensing API")
set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
endif()
set(CPACK_GENERATOR "TGZ;ZIP")

include(CPack)

# Summary
message(STATUS "")
message(STATUS "LicenseSeat C++ SDK ${PROJECT_VERSION}")
message(STATUS "  Build tests:    ${LICENSESEAT_BUILD_TESTS}")
message(STATUS "  Build examples: ${LICENSESEAT_BUILD_EXAMPLES}")
message(STATUS "  clang-tidy:     ${LICENSESEAT_ENABLE_CLANG_TIDY}")
message(STATUS "  Dependencies:   Bundled (nlohmann/json, cpp-httplib, PicoSHA2)")
message(STATUS "  External:       OpenSSL (TLS, Ed25519, AES-GCM)")
message(STATUS "")
