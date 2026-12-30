# veryLink trimmed embedded C11 SDK component for ESP-IDF v5.x (ESP32 / ESP32-S3 / ESP32-C6)
# Usage: add `<path-to-veryLink>/esp32` to EXTRA_COMPONENT_DIRS in your ESP-IDF project CMakeLists.txt
# and add `verylink` (or `esp32`) to PRIV_REQUIRES / REQUIRES.

set(VLINK_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")

set(VLINK_ESP32_SRCS
    "${VLINK_ROOT}/third_party/monocypher/monocypher.c"
    "${VLINK_ROOT}/src/util/buf.c"
    "${VLINK_ROOT}/src/util/varint.c"
    "${VLINK_ROOT}/src/wire/frame.c"
    "${VLINK_ROOT}/src/wire/packet.c"
    "${VLINK_ROOT}/src/crypto/noise.c"
    "${VLINK_ROOT}/src/identity/base32.c"
    "${VLINK_ROOT}/src/identity/identity.c"
    "${VLINK_ROOT}/src/identity/pairing.c"
    "${VLINK_ROOT}/src/identity/sas.c"
    "${VLINK_ROOT}/src/path/bbr.c"
    "${VLINK_ROOT}/src/path/policy.c"
    "${VLINK_ROOT}/src/core/cc.c"
    "${VLINK_ROOT}/src/core/conn.c"
    "${VLINK_ROOT}/src/core/error.c"
    "${VLINK_ROOT}/src/core/fec.c"
    "${VLINK_ROOT}/src/core/link.c"
    "${VLINK_ROOT}/src/core/node.c"
    "${VLINK_ROOT}/src/core/pacer.c"
    "${VLINK_ROOT}/src/core/transfer.c"
)

if(CONFIG_VLINK_ENABLE_NAMED)
    list(APPEND VLINK_ESP32_SRCS
        "${VLINK_ROOT}/src/path/rv_client.c"
        "${VLINK_ROOT}/src/named/wire.c"
        "${VLINK_ROOT}/src/named/client.c"
    )
endif()

if(CONFIG_VLINK_ENABLE_SERVICE)
    list(APPEND VLINK_ESP32_SRCS
        "${VLINK_ROOT}/src/service/service.c"
        "${VLINK_ROOT}/src/service/directory.c"
    )
endif()

idf_component_register(
    SRCS ${VLINK_ESP32_SRCS}
    INCLUDE_DIRS
        "${VLINK_ROOT}/include"
        "${VLINK_ROOT}/modules/bbr/include"
        "${VLINK_ROOT}/src/named/include"
        "${VLINK_ROOT}/src/service/include"
    PRIV_INCLUDE_DIRS
        "${VLINK_ROOT}/src"
        "${VLINK_ROOT}/third_party/monocypher"
    REQUIRES
        lwip
        esp_timer
        esp_hw_support
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC
    VLINK_EMBEDDED=1
    VLINK_OMIT_PUNCH=1
    VLINK_OMIT_STUN=1
    VLINK_OMIT_FORWARD=1
    VLINK_OMIT_TASKS=1
)

if(NOT CONFIG_VLINK_ENABLE_NAMED)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC VLINK_OMIT_RENDEZVOUS_CLIENT=1)
endif()

target_compile_options(${COMPONENT_LIB} PRIVATE
    -std=gnu11
    -Os
    -Wno-unused-function
)
