#!/usr/bin/env bash
set -euo pipefail

sample="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$(cd "$sample/../../.." && pwd -P)"
output="$project/target/speech-android"
sherpa="$output/sherpa-sdk/android"
if [[ "$(uname -s)" == Darwin ]]; then
  default_sdk="$HOME/Library/Android/sdk"
else
  default_sdk="$HOME/Android/Sdk"
fi
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
tools="$ANDROID_HOME/build-tools/${ANDROID_BUILD_TOOLS_VERSION:-35.0.0}"
platform="$ANDROID_HOME/platforms/${ANDROID_PLATFORM:-android-35}/android.jar"
linkers=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android26-clang)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${linkers[0]}"
export CARGO_TARGET_DIR="$output/rust"

if [[ -z "${DATA_MEDIAPIPE_SPEECH_LIBRARY:-}" ]]; then
  bash "$sample/../build-native.sh" android "$@"
fi
if [[ ! -f "$sherpa/libsherpa-onnx-c-api.so" ]]; then
  bash "$sample/../build-sherpa.sh" android
fi
library="${DATA_MEDIAPIPE_SPEECH_LIBRARY:-$output/libdata_mediapipe_speech_session.so}"
cargo +1.95.0 build --locked --release --target aarch64-linux-android \
  --manifest-path "$sample/native/Cargo.toml"

mkdir -p "$output"/{classes,dex,apk/lib/arm64-v8a}
java_tools=""
if [[ -n "${JAVA_HOME:-}" ]]; then java_tools="$JAVA_HOME/bin/"; fi
sources=("$sample"/src/org/lingxi/datagraph/speech/*.java)
"${java_tools}javac" -encoding UTF-8 --release 8 -classpath "$platform" \
  -d "$output/classes" "${sources[@]}"
"${java_tools}jar" cf "$output/classes.jar" -C "$output/classes" .
"$tools/d8" --min-api 26 --lib "$platform" --output "$output/dex" "$output/classes.jar"

cp "$output/dex/classes.dex" "$output/apk/"
install -m 644 "$library" "$output/apk/lib/arm64-v8a/libdata_mediapipe_speech_session.so"
install -m 644 "$output/rust/aarch64-linux-android/release/libdata_mediapipe_speech_android.so" \
  "$sherpa/libonnxruntime.so" "$sherpa/libsherpa-onnx-c-api.so" \
  "$output/apk/lib/arm64-v8a/"
install -m 644 "${linkers[0]%/*}/../sysroot/usr/lib/aarch64-linux-android/libc++_shared.so" \
  "$output/apk/lib/arm64-v8a/"

llvm_bin="${linkers[0]%/*}"
mkdir -p "$output/symbols"
for library_name in libdata_mediapipe_speech_session.so libdata_mediapipe_speech_android.so libc++_shared.so; do
  packaged="$output/apk/lib/arm64-v8a/$library_name"
  "$llvm_bin/llvm-objcopy" --only-keep-debug "$packaged" "$output/symbols/$library_name.debug"
  "$llvm_bin/llvm-strip" --strip-unneeded "$packaged"
done

unsigned="$output/unsigned.apk"
"$tools/aapt2" link -I "$platform" --manifest "$sample/AndroidManifest.xml" \
  -o "$unsigned"
(
  cd "$output/apk"
  zip -q -0 -u "$unsigned" classes.dex lib/arm64-v8a/*.so
)
"$tools/zipalign" -P 16 -f 4 "$unsigned" "$output/aligned.apk"
if [[ ! -f "$output/debug.keystore" ]]; then
  "${java_tools}keytool" -genkeypair -keystore "$output/debug.keystore" \
    -storepass android -keypass android -alias speech-demo -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Data Graph Speech Debug"
fi
"$tools/apksigner" sign --ks "$output/debug.keystore" --ks-pass pass:android \
  --out "$output/data-graph-speech.apk" "$output/aligned.apk"
"$tools/apksigner" verify "$output/data-graph-speech.apk"
printf 'Speech APK: %s\n' "$output/data-graph-speech.apk"
