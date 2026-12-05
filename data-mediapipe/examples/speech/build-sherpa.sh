#!/usr/bin/env bash
set -euo pipefail

example_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$(cd "$example_dir/../.." && pwd -P)"
mode="${1:?pass android or macos}"
output="$project/target/speech-$mode"
download_dir="$project/target/speech-downloads"
archive="$download_dir/sherpa-onnx-v2.0.3.tar.gz"
patches=("$example_dir/sherpa-vad.patch" "$example_dir/sherpa-speech.patch"
  "$example_dir/sherpa-matcha.patch")
sdk="$output/sherpa-sdk"
patch_id="$(cat "${patches[@]}" | shasum -a 256 | cut -c1-16)"
source="$output/sherpa-source-$patch_id"
build="$output/sherpa-cmake-$patch_id"

case "$mode" in
  android)
    default_sdk="$HOME/Android/Sdk"
    if [[ "$(uname -s)" == Darwin ]]; then
      default_sdk="$HOME/Library/Android/sdk"
    fi
    sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}"
    ndk="${ANDROID_NDK_HOME:-$sdk_root/ndk/28.2.13676358}"
    platform=(
      -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake"
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26
      -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON
      -DCMAKE_INSTALL_RPATH='$ORIGIN'
    )
    extension=so
    runtime="$build/_deps/onnxruntime-src/jni/arm64-v8a"
    ;;
  macos)
    platform=(-DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_INSTALL_RPATH=@loader_path)
    extension=dylib
    runtime="$build/_deps/onnxruntime-src/lib"
    ;;
  *)
    printf 'Expected android or macos.\n' >&2
    exit 2
    ;;
esac

mkdir -p "$download_dir" "$output"
if [[ ! -f "$archive" ]]; then
  curl --fail --location --silent --show-error --retry 2 \
    --output "$archive.part" https://codeload.github.com/k2-fsa/sherpa-onnx/tar.gz/refs/tags/v2.0.3
  mv "$archive.part" "$archive"
fi
printf '%s  %s\n' 40e2ded061e16eda9750a49d1dee78ba308d5c37fc544108d8a660611d3b4c8d \
  "$archive" | shasum -a 256 -c -
if [[ ! -f "$source/CMakeLists.txt" ]]; then
  staging="$(mktemp -d "$output/sherpa-src.XXXXXX")"
  tar -xzf "$archive" --strip-components=1 -C "$staging"
  for speech_patch in "${patches[@]}"; do
    patch -d "$staging" -p1 < "$speech_patch"
  done
  mv "$staging" "$source"
fi

cmake -S "$source" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DSHERPA_ONNX_ENABLE_BINARY=OFF -DSHERPA_ONNX_BUILD_C_API_EXAMPLES=OFF \
  -DSHERPA_ONNX_ENABLE_JNI=OFF -DSHERPA_ONNX_ENABLE_PORTAUDIO=OFF \
  -DSHERPA_ONNX_ENABLE_WEBSOCKET=OFF -DSHERPA_ONNX_ENABLE_SPEAKER_DIARIZATION=OFF \
  -DSHERPA_ONNX_USE_PRE_INSTALLED_ONNXRUNTIME_IF_AVAILABLE=OFF \
  "${platform[@]}"
cmake --build "$build" --parallel "${DATA_MEDIAPIPE_SPEECH_JOBS:-8}" --target sherpa-onnx-c-api

mkdir -p "$sdk/$mode" "$sdk/include/sherpa-onnx/c-api"
install -m 644 "$source/sherpa-onnx/c-api/c-api.h" "$sdk/include/sherpa-onnx/c-api/"
install -m 644 "$build/lib/libsherpa-onnx-c-api.$extension" "$sdk/$mode/"
if [[ "$mode" == android ]]; then
  strip_tools=("$ndk"/toolchains/llvm/prebuilt/*/bin/llvm-strip)
  "${strip_tools[0]}" --strip-unneeded "$sdk/android/libsherpa-onnx-c-api.so"
  install -m 644 "$runtime/libonnxruntime.so" "$sdk/android/"
else
  cp -P "$runtime"/libonnxruntime*.dylib "$sdk/macos/"
fi
