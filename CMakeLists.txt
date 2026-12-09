cmake_minimum_required(VERSION 3.21)
project(scatter-patcher VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "scatter-patcher requires 64-bit Windows.")
endif()

add_executable(scatter-patcher patcher.cpp cli.hpp)
target_compile_features(scatter-patcher PRIVATE cxx_std_17)
target_compile_definitions(scatter-patcher PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(scatter-patcher PRIVATE bcrypt advapi32 shell32 user32)
set_target_properties(scatter-patcher PROPERTIES
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
)
foreach(config Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${config}" config_upper)
    set_target_properties(scatter-patcher PROPERTIES
        "RUNTIME_OUTPUT_DIRECTORY_${config_upper}" "${CMAKE_BINARY_DIR}"
    )
endforeach()

if(MSVC)
    target_compile_options(scatter-patcher PRIVATE /W4 /WX /permissive- /utf-8)
    target_link_options(scatter-patcher PRIVATE /DYNAMICBASE /NXCOMPAT)
endif()
