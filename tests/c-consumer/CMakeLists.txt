cmake_minimum_required(VERSION 3.15)
project(licenseseat_c_consumer LANGUAGES C)

find_package(licenseseatC CONFIG REQUIRED)
add_executable(licenseseat_c_consumer main.c)
target_link_libraries(licenseseat_c_consumer PRIVATE licenseseat::licenseseat_c)
