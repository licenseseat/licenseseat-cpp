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
