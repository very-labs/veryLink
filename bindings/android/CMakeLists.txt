cmake_minimum_required(VERSION 3.22)
project(verylink_android C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

get_filename_component(VLINK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

# Enable required SDK libraries (named, directory, service) while omitting desktop tools/tests
set(VLINK_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
set(VLINK_BUILD_TOOLS     OFF CACHE BOOL "" FORCE)
set(VLINK_BUILD_NAMED     ON  CACHE BOOL "" FORCE)
set(VLINK_BUILD_DIRECTORY ON  CACHE BOOL "" FORCE)
set(VLINK_BUILD_SERVICE   ON  CACHE BOOL "" FORCE)
add_subdirectory("${VLINK_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/verylink_core_build" EXCLUDE_FROM_ALL)

add_library(verylink_jni SHARED
    "${CMAKE_CURRENT_SOURCE_DIR}/vlink_jni.c"
    "${VLINK_ROOT}/bindings/verypass/bridge.c"
    "${VLINK_ROOT}/bindings/verypass/forwarder.c"
)

target_include_directories(verylink_jni PRIVATE
    "${VLINK_ROOT}/include"
    "${VLINK_ROOT}/src"
    "${VLINK_ROOT}/src/service/include"
    "${VLINK_ROOT}/src/named/include"
    "${VLINK_ROOT}/bindings/verypass/include"
)

target_compile_options(verylink_jni PRIVATE -Wall -Wextra -Werror -Wshadow -fvisibility=hidden)

target_link_libraries(verylink_jni PRIVATE
    vlink_core
    verylink::named
    verylink::directory
    verylink::service
    log
)
