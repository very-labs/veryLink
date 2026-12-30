# veryLink ESP32 / ESP-IDF Embedded SDK Component

Trimmed pure-C11 `veryLink` component for ESP-IDF v5.x (`ESP32`, `ESP32-S3`, `ESP32-C6`).

## Included Capabilities
- **Noise `XXpsk3` authenticated encryption** (`X25519` + `XChaCha20-Poly1305` + `BLAKE2b` via Monocypher)
- **Hardware TRNG & monotonic clock** (`esp_fill_random()` + `esp_timer_get_time()`)
- **Reliable & realtime stream transport** (`vlink_node`, `vlink_conn`, `vlink_stream`, Lane-R datagrams, BBRv2/SSCP CC)
- **Optional relay & service directory clients** (`CONFIG_VLINK_ENABLE_NAMED`, `CONFIG_VLINK_ENABLE_SERVICE`)

## Omitted Host-Only Modules (Compile-Time Trimmed)
`VLINK_OMIT_PUNCH`, `VLINK_OMIT_STUN`, `VLINK_OMIT_RENDEZVOUS_CLIENT`, `VLINK_OMIT_FORWARD`, `VLINK_OMIT_TASKS`, plus host IPC / `ifaddrs` / `vlink-mesh` / `vlinkd`.

## Integration
In your ESP-IDF project's root `CMakeLists.txt`:
```cmake
set(EXTRA_COMPONENT_DIRS "/path/to/veryLink/esp32")
```
In your component's `main/CMakeLists.txt`:
```cmake
idf_component_register(
    SRCS "app_main.c"
    PRIV_REQUIRES esp32
)
```
Then include `<vlink/vlink.h>`, `<vlink/named.h>`, or `<vlink/directory.h>`.
