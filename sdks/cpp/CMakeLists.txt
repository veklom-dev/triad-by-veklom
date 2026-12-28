cmake_minimum_required(VERSION 3.20)
project(triad_cpp_sdk VERSION 2.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(TRIAD_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")

add_library(triad_sdk INTERFACE)
target_include_directories(triad_sdk INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${TRIAD_ROOT}/triadd/include"
)

find_library(TRIAD_CORE_LIB
    NAMES triad_core libtriad_core
    PATHS "${TRIAD_ROOT}/lib"
    REQUIRED
)

add_executable(triad_cpp_example src/example.cpp)
target_link_libraries(triad_cpp_example PRIVATE triad_sdk "${TRIAD_CORE_LIB}")
if(WIN32)
    target_link_libraries(triad_cpp_example PRIVATE ws2_32 userenv bcrypt ntdll)
elseif(UNIX AND NOT APPLE)
    target_link_libraries(triad_cpp_example PRIVATE m dl pthread)
endif()
