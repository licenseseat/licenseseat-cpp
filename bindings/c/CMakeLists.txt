add_library(licenseseat_c SHARED api.cpp)
add_library(licenseseat::licenseseat_c ALIAS licenseseat_c)
target_compile_definitions(licenseseat_c PRIVATE LICENSESEAT_C_BUILD)
target_include_directories(licenseseat_c PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(licenseseat_c PRIVATE licenseseat::licenseseat)
set_target_properties(licenseseat_c PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
    WINDOWS_EXPORT_ALL_SYMBOLS OFF)

if(WIN32)
    target_sources(licenseseat_c PRIVATE licenseseat_c.def)
    if(MINGW)
        target_link_options(licenseseat_c PRIVATE -Wl,--kill-at)
        set_target_properties(licenseseat_c PROPERTIES PREFIX "")
    endif()
elseif(APPLE)
    target_link_options(licenseseat_c PRIVATE "-Wl,-exported_symbol,_licenseseat_*")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(licenseseat_c PRIVATE "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
endif()

# A C-only consumer of the installed DLL needs neither C++ nor an OpenSSL SDK.
install(TARGETS licenseseat_c EXPORT licenseseatCTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT CBinding
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT CBinding
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT CBinding)
install(FILES include/licenseseat/licenseseat.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/licenseseat COMPONENT CBinding)
install(EXPORT licenseseatCTargets
    FILE licenseseatCConfig.cmake
    NAMESPACE licenseseat::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/licenseseatC COMPONENT CBinding)
install(FILES LicenseSeat.bas LicenseSeat.pas
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenseseat-c COMPONENT CBinding)
