# Examples CMakeLists.txt

add_executable(basic_usage basic_usage.cpp)

target_link_libraries(basic_usage
    PRIVATE
        licenseseat::licenseseat
)

# Set output directory
set_target_properties(basic_usage PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/examples
)

add_executable(licenseseat_verify_machine_file python/verify_machine_file.cpp)
target_link_libraries(licenseseat_verify_machine_file PRIVATE licenseseat::licenseseat)
target_include_directories(licenseseat_verify_machine_file SYSTEM PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../deps)

if(LICENSESEAT_BUILD_TESTS)
    # Copy the exact Quick Start block into a translation unit. The SDK's
    # normal build then checks the published snippet on each platform.
    set(readme "${CMAKE_CURRENT_SOURCE_DIR}/../README.md")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${readme}")
    file(READ "${readme}" guide)
    string(REPLACE "\r\n" "\n" guide "${guide}")
    string(FIND "${guide}" "## Quick Start\n" quick_start)
    if(quick_start LESS 0)
        message(FATAL_ERROR "Missing README Quick Start")
    endif()
    string(SUBSTRING "${guide}" ${quick_start} -1 section)
    string(REGEX MATCH "```cpp\n([^`]+)\n```" block "${section}")
    if(NOT block)
        message(FATAL_ERROR "Expected a C++ example under Quick Start")
    endif()
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/readme_quickstart.cpp" "${CMAKE_MATCH_1}\n")
    add_library(licenseseat_readme_quickstart OBJECT "${CMAKE_CURRENT_BINARY_DIR}/readme_quickstart.cpp")
    target_link_libraries(licenseseat_readme_quickstart PRIVATE licenseseat::licenseseat)

    add_test(NAME Example.NoArguments COMMAND basic_usage)
    set_tests_properties(Example.NoArguments PROPERTIES PASS_REGULAR_EXPRESSION "Usage: basic_usage")
    add_test(NAME Example.RejectsMissingKey COMMAND basic_usage activate)
    set_tests_properties(Example.RejectsMissingKey PROPERTIES
        ENVIRONMENT "LICENSESEAT_EXAMPLE_API_KEY=pk_test_example;LICENSESEAT_EXAMPLE_PRODUCT_SLUG=example;LICENSESEAT_EXAMPLE_STORAGE=${CMAKE_CURRENT_BINARY_DIR}/empty-cache;LICENSESEAT_EXAMPLE_LICENSE_KEY="
        PASS_REGULAR_EXPRESSION "Set LICENSESEAT_EXAMPLE_LICENSE_KEY")
endif()
