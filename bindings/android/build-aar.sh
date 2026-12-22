#!/usr/bin/env bash
# Build multi-ABI Android native shared libraries (`libverylink_jni.so`) and assemble
# a drop-in Gradle Android library layout (`src/main/jniLibs/<abi>/libverylink_jni.so` + Kotlin sources).
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk ./bindings/android/build-aar.sh [ABIS...]
# Default ABIs: arm64-v8a armeabi-v7a x86_64
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_ROOT="${REPO_ROOT}/build-android"
DIST_DIR="${OUT_ROOT}/dist"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
    NDK="$(ls -1d "${ANDROID_HOME}/ndk"/* 2>/dev/null | sort -V | tail -n1 || true)"
fi
if [ -z "$NDK" ] || [ ! -f "${NDK}/build/cmake/android.toolchain.cmake" ]; then
    echo "error: ANDROID_NDK_HOME not found (expected android.toolchain.cmake)" >&2
    exit 2
fi

GEN_ARGS=()
if command -v ninja >/dev/null 2>&1; then
    GEN_ARGS=(-G Ninja)
fi

API_LEVEL="${ANDROID_API_LEVEL:-24}"
if [ "$#" -gt 0 ]; then
    ABIS=("$@")
else
    ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
fi

rm -rf "${DIST_DIR}" "${OUT_ROOT}/verylink-android-native.zip"
mkdir -p "${DIST_DIR}/src/main/jniLibs" "${DIST_DIR}/src/main/java/com/verylink/sdk"

for abi in "${ABIS[@]}"; do
    echo "[verylink-android] Building ${abi} (API ${API_LEVEL})..."
    BUILD_DIR="${OUT_ROOT}/cmake-${abi}"
    cmake -S "${SCRIPT_DIR}" -B "${BUILD_DIR}" "${GEN_ARGS[@]}" \
        -DCMAKE_TOOLCHAIN_FILE="${NDK}/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI="${abi}" \
        -DANDROID_PLATFORM="android-${API_LEVEL}" \
        -DCMAKE_BUILD_TYPE=Release
    cmake --build "${BUILD_DIR}" --target verylink_jni
    mkdir -p "${DIST_DIR}/src/main/jniLibs/${abi}"
    cp -f "${BUILD_DIR}/libverylink_jni.so" "${DIST_DIR}/src/main/jniLibs/${abi}/libverylink_jni.so"
done

cp -f "${SCRIPT_DIR}"/*.kt "${DIST_DIR}/src/main/java/com/verylink/sdk/"

cat > "${DIST_DIR}/src/main/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
</manifest>
EOF

cat > "${DIST_DIR}/build.gradle.kts" <<'EOF'
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.verylink.sdk"
    compileSdk = 35
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
EOF

if command -v zip >/dev/null 2>&1; then
    (cd "${DIST_DIR}" && zip -qr "${OUT_ROOT}/verylink-android-module.zip" build.gradle.kts src)
    echo "[verylink-android] Packaged drop-in Gradle library module: ${OUT_ROOT}/verylink-android-module.zip"
fi
echo "[verylink-android] Ready Gradle library module (jniLibs + Kotlin + build.gradle.kts): ${DIST_DIR}"
