# AGENTS.md

Guidance for AI coding agents and contributors working in `veryLink`.

## Build & Verification Commands

- **C11 core, 18 standalone modules, and CTest suite**:
  ```bash
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DVLINK_BUILD_TESTS=ON
  cmake --build build --parallel
  ./build/vlink_unit
  ctest --test-dir build --output-on-failure
  ```
- **Full build including gateway & relay daemons (`vlinkd`, `vlink-relay`, `vlink-access`)**:
  ```bash
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DVLINK_BUILD_TESTS=ON -DVLINK_BUILD_NAMED=ON \
    -DVLINK_BUILD_SERVICE=ON -DVLINK_BUILD_DIRECTORY=ON -DVLINK_BUILD_VLINKD=ON
  cmake --build build --parallel
  ```
- **Browser / Node.js SDK (`@verylink/web`)**:
  ```bash
  node bindings/web/test.mjs
  ```
- **Python tools & gateway tests**:
  ```bash
  python3 -m py_compile tools/home/gateway.py tools/gateway/vlink_mcp.py tools/gateway/console.py
  python3 -m unittest tests/home_dynamic.py
  ```
- **Apple SDK (SwiftPM)**:
  ```bash
  swift test
  ```

## Architectural Invariants (Do Not Break)

1. **Keep `libvlink_core` lean and pure C11**:
   - No hidden internal threads (all callbacks run inside caller-driven `vlink_poll()`).
   - No external runtime dependencies (only vendored `third_party/monocypher`).
   - Do not add logging/monitoring/async-runtime SDKs to core; put heavy features in `modules/*`, `tools/*`, or host adapters.
2. **Respect layer boundaries**:
   - `vlink_carrier_ops` carries opaque encrypted bytes/datagrams only; authentication, QoS, and cancellation belong in Layer 2/3.
   - `vlink_ext` + `VLCAPS` host optional/private protocol extensions without bloating the core ABI.
   - `tools/gateway/grants.h` exposes `vlink_grant_store` so storage backends stay swappable.
3. **Security & hygiene**:
   - Reject unauthenticated peers by default across C, Swift, Android, and `@verylink/web`.
   - Maintain strict IPv4/IPv6 SSRF guards in `src/mesh/mesh_socks.c` (including `fd00:ec2::/32`, `::/96`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `64:ff9b::/96`).
   - Keep `vlink_grant_store` / `vlinkd` admin root keys isolated from data-plane keys; wipe temporary secrets after use.
   - Never commit private keys, real IPs, personal paths, or internal notes.
4. **Compiler warnings are errors**:
   - C targets compile with `-Wall -Wextra -Werror -Wshadow` (keep changes warning-free).
