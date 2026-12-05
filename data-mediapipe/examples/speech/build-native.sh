#!/usr/bin/env bash
set -euo pipefail

example_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$(cd "$example_dir/../.." && pwd -P)"
mediapipe="$(cd "$project/../mediapipe" && pwd -P)"
mode="${1:?pass android or macos}"
shift

output="$project/target/speech-$mode"
workspace="$output/workspace"
bash "$example_dir/build-sherpa.sh" "$mode"
sherpa="$output/sherpa-sdk"
mkdir -p "$workspace" "$output/sherpa"
for item in android macos include; do
  ln -sfn "$sherpa/$item" "$output/sherpa/$item"
done
cp "$project/native/data_mediapipe/speech/sherpa.BUILD.bazel" "$output/sherpa/BUILD.bazel"
touch "$output/sherpa/WORKSPACE"
for entry in "$mediapipe"/* "$mediapipe"/.bazelrc "$mediapipe"/.bazelversion; do
  name="${entry##*/}"
  case "$name" in
    bazel-*|WORKSPACE|MODULE.bazel|MODULE.bazel.lock) continue ;;
  esac
  ln -sfn "$entry" "$workspace/$name"
done
cp "$mediapipe/MODULE.bazel" "$workspace/MODULE.bazel"
cp "$mediapipe/WORKSPACE" "$workspace/WORKSPACE"
cat >> "$workspace/WORKSPACE" <<EOF

local_repository(name = "data_mediapipe_sherpa", path = "$output/sherpa")
EOF

target_flags=(-c opt)
startup_flags=(--output_user_root="$output/bazel")
if [[ -n "${JAVA_HOME:-}" ]]; then
  startup_flags+=(--server_javabase="$JAVA_HOME")
  target_flags+=(--java_runtime_version=local_jdk --tool_java_runtime_version=local_jdk)
fi

case "$mode" in
  android)
    if [[ "$(uname -s)" == Darwin ]]; then
      default_sdk="$HOME/Library/Android/sdk"
      cat >> "$workspace/MODULE.bazel" <<'EOF'

use_repo(
    use_extension("@build_bazel_apple_support//crosstool:setup.bzl", "apple_cc_configure_extension"),
    speech_apple_cc = "local_config_apple_cc",
)
EOF
      target_flags+=(--host_crosstool_top=@speech_apple_cc//:toolchain --host_features=-layering_check)
    else
      default_sdk="$HOME/Android/Sdk"
    fi
    export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}"
    export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
    cat >> "$workspace/WORKSPACE" <<'EOF'

android_sdk_repository(name = "androidsdk")
android_ndk_repository(name = "androidndk", api_level = 26)
bind(name = "android/crosstool", actual = "@androidndk//:toolchain")
register_toolchains("@androidsdk//:all", "@androidndk//:all")
EOF
    target_flags+=(--config=android_arm64 --linkopt=-Wl,-z,max-page-size=16384)
    ;;
  macos)
    ;;
  *)
    echo "Expected android or macos" >&2
    exit 2
    ;;
esac

cd "$workspace"
bazelisk "${startup_flags[@]}" build --jobs=8 --lockfile_mode=off \
  --define MEDIAPIPE_DISABLE_GPU=1 --package_path="%workspace%:$project/native" \
  "${target_flags[@]}" "$@" //data_mediapipe/speech:libdata_mediapipe_speech_session.so

install -m 644 bazel-bin/data_mediapipe/speech/libdata_mediapipe_speech_session.so \
  "$output/libdata_mediapipe_speech_session.so"
printf 'Speech session library: %s\n' "$output/libdata_mediapipe_speech_session.so"
