#!/usr/bin/env bash
set -euo pipefail

sample_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_dir="$(cd "$sample_dir/.." && pwd -P)"
mediapipe_dir="$(cd "${DATA_GRAPH_ANDROID_MEDIAPIPE_DIR:-$repo_dir/mediapipe}" && pwd -P)"
build_dir="${DATA_GRAPH_ANDROID_BUILD_DIR:-$sample_dir/target/android}"
mkdir -p "$build_dir"
build_dir="$(cd "$build_dir" && pwd -P)"
workspace="$build_dir/workspace"
app_package="$workspace/android_sample"
single_model="${DATA_GRAPH_YOLO26_SINGLE_MODEL:-}"
dual_model="${DATA_GRAPH_YOLO26_MODEL:-}"
ocr_models="${DATA_GRAPH_ANDROID_OCR_MODELS_DIR:-}"
segmentation_model="${DATA_GRAPH_ANDROID_SEGMENTATION_MODEL:-}"

host_system="$(uname -s)"
if [[ "$host_system" == Darwin ]]; then
  default_sdk="$HOME/Library/Android/sdk"
else
  default_sdk="$HOME/Android/Sdk"
fi
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
linkers=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android24-clang)
if [[ ! -d "$ANDROID_HOME/platforms" || ! -x "${linkers[0]}" ]]; then
  echo "Set ANDROID_HOME and ANDROID_NDK_HOME to an Android SDK and NDK r28 installation." >&2
  exit 1
fi
ndk_tools="${linkers[0]%/*}"

export CARGO_TARGET_DIR="$build_dir/rust"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${linkers[0]}"
cargo_features=()
webrtc_flags=()
if [[ "${DATA_GRAPH_ANDROID_WEBRTC:-0}" == 1 ]]; then
  cargo_features+=(--features=webrtc)
  webrtc_flags+=(--define=sample_webrtc=enabled)
  export CC_aarch64_linux_android="${CC_aarch64_linux_android:-${linkers[0]}}"
  export CXX_aarch64_linux_android="${CXX_aarch64_linux_android:-${linkers[0]}++}"
  export AR_aarch64_linux_android="${AR_aarch64_linux_android:-$ndk_tools/llvm-ar}"
fi
cargo +1.95.0 build --release --locked --target aarch64-linux-android \
  --manifest-path "$sample_dir/native/Cargo.toml" ${cargo_features[@]+"${cargo_features[@]}"}
if [[ "${DATA_GRAPH_ANDROID_WEBRTC:-0}" == 1 ]]; then
  cargo +1.95.0 build --release --locked --target aarch64-linux-android \
    --manifest-path "$repo_dir/data-media-codec/Cargo.toml"
fi

# Use the project's MediaPipe workspace and add SDK rules in an isolated build directory.
mkdir -p "$app_package"
for entry in "$mediapipe_dir"/* "$mediapipe_dir"/.bazelrc "$mediapipe_dir"/.bazelversion; do
  name="${entry##*/}"
  case "$name" in
    bazel-*|WORKSPACE|MODULE.bazel|MODULE.bazel.lock) continue ;;
  esac
  ln -sfn "$entry" "$workspace/$name"
done
cp "$mediapipe_dir/WORKSPACE" "$workspace/WORKSPACE"
# Use the Android GPU plugin from the same LiteRT revision pinned by MediaPipe.
cat >> "$workspace/WORKSPACE" <<'EOF'

load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_file")

http_file(
    name = "sample_litert_gpu",
    downloaded_file_path = "libLiteRtClGlAccelerator.so",
    sha256 = "6ec1f5d515960dba1d022df8f966b34a1bfed44cc3981ca8aaa5de921f6d2d34",
    urls = ["https://media.githubusercontent.com/media/google-ai-edge/LiteRT/f3c8f18acbf1563e0f8f91d1d0b69f872d45202b/litert/prebuilt/android_arm64/libLiteRtClGlAccelerator.so"],
)
EOF
if ! grep -q '^android_sdk_repository(' "$workspace/WORKSPACE"; then
  printf '\nandroid_sdk_repository(name = "androidsdk")\n' >> "$workspace/WORKSPACE"
fi
if ! grep -q '^android_ndk_repository(' "$workspace/WORKSPACE"; then
  ndk_api_level=24
  if [[ -n "$single_model" || -n "$dual_model" ]]; then
    ndk_api_level=26
  fi
  cat >> "$workspace/WORKSPACE" <<EOF

android_ndk_repository(name = "androidndk", api_level = $ndk_api_level)
bind(name = "android/crosstool", actual = "@androidndk//:toolchain")
register_toolchains("@androidsdk//:all", "@androidndk//:all")
EOF
fi
cp "$mediapipe_dir/MODULE.bazel" "$workspace/MODULE.bazel.in"
host_flags=()
if [[ "$host_system" == Darwin ]]; then
  # Use the Apple toolchain for host-side tools such as protoc.
  cat >> "$workspace/MODULE.bazel.in" <<'EOF'

use_repo(
    use_extension("@build_bazel_apple_support//crosstool:setup.bzl", "apple_cc_configure_extension"),
    sample_apple_cc = "local_config_apple_cc",
)
EOF
  host_flags+=(
    --host_crosstool_top=@sample_apple_cc//:toolchain
    --host_features=-layering_check
    '--strategy_regexp=Executing genrule //mediapipe/models:.*_ln=local'
  )
fi
mv -f "$workspace/MODULE.bazel.in" "$workspace/MODULE.bazel"
ln -sfn "$repo_dir/data-mediapipe/native/data_mediapipe" "$workspace/data_mediapipe"
ln -sfn "$repo_dir/data-mediapipe/android" "$workspace/data_mediapipe_android"
ln -sfn "$repo_dir/data-media-codec/android" "$workspace/data_media_codec_android"
mkdir -p "$workspace/data_media_codec_native"
ln -sfn "$repo_dir/data-media-codec/native/BUILD.bazel" "$workspace/data_media_codec_native/BUILD.bazel"
ln -sfn "$repo_dir/data-media-codec/native/annex_b.h" "$workspace/data_media_codec_native/annex_b.h"
if [[ "${DATA_GRAPH_ANDROID_WEBRTC:-0}" == 1 ]]; then
  ln -sfn "$CARGO_TARGET_DIR/aarch64-linux-android/release/libdata_media_codec.a" \
    "$workspace/data_media_codec_native/libdata_media_codec.a"
fi
ln -sfn "$repo_dir/data-ocr/native/data_ocr" "$workspace/data_ocr"
for entry in "$sample_dir/app"/*; do
  ln -sfn "$entry" "$app_package/${entry##*/}"
done

detector_flags=()
apk_name="data-graph-camera.apk"
apk_target="data_graph_camera"
ln -sfn "$mediapipe_dir/mediapipe/models/ssdlite_object_detection_labelmap.txt" \
  "$app_package/ssd_detector_labels.txt"
npu_library_dir=""
for asset in npu yolo26n_batch1.tflite yolo26n_batch2.tflite \
    yolo26n_batch1_sm8650.tflite yolo26n_batch2_sm8650.tflite; do
  if [[ -L "$app_package/$asset" ]]; then
    rm -- "$app_package/$asset"
  fi
done
if [[ -n "$single_model" || -n "$dual_model" ]]; then
  if [[ -n "${DATA_GRAPH_NPU_LIB_DIR:-}" ]]; then
    npu_library_dir="$(cd "$DATA_GRAPH_NPU_LIB_DIR" && pwd -P)"
    ln -sfn "$npu_library_dir" "$app_package/npu"
  fi
  detector_flags+=(--define=sample_detector=yolo26)
  apk_name="data-graph-camera-yolo26.apk"
fi
labels=""
has_aot=false
needs_jit=false
for batch in 1 2; do
  if [[ "$batch" == 1 ]]; then
    model="$single_model"
    aot="${DATA_GRAPH_SM8650_SINGLE_MODEL:-}"
  else
    model="$dual_model"
    aot="${DATA_GRAPH_SM8650_MODEL:-}"
  fi
  if [[ -n "$aot" && ( -z "$model" || -z "$npu_library_dir" || ! -f "$aot" ) ]]; then
    echo "SM8650 batch $batch requires its precompiled model, portable model and Qualcomm libraries." >&2
    exit 1
  fi
  if [[ -z "$model" ]]; then
    continue
  fi
  model="$(realpath "$model")"
  model_labels="${model%.tflite}.labels.txt"
  if [[ ! -f "$model" || ! -f "$model_labels" ]]; then
    echo "Provide the YOLO26 batch $batch TFLite model with its matching .labels.txt." >&2
    exit 1
  fi
  if [[ -n "$labels" ]] && ! cmp -s "$labels" "$model_labels"; then
    echo "Both YOLO26 models must use the same class labels in the same order." >&2
    exit 1
  fi
  labels="$model_labels"
  ln -sfn "$model" "$app_package/yolo26n_batch$batch.tflite"
  if [[ -n "$aot" ]]; then
    ln -sfn "$(realpath "$aot")" "$app_package/yolo26n_batch${batch}_sm8650.tflite"
    has_aot=true
  else
    needs_jit=true
  fi
done
if [[ -n "$labels" ]]; then
  ln -sfn "$labels" "$app_package/detector_labels.txt"
fi
vision_assets=(ppocr_det_nhwc.tflite ppocr_rec_nhwc.tflite ppocrv5_dict.txt
               selfie_segmentation_landscape.tflite)
for asset in "${vision_assets[@]}"; do
  if [[ -L "$app_package/$asset" ]]; then
    rm -- "$app_package/$asset"
  fi
done
if [[ -n "$ocr_models" || -n "$segmentation_model" ]]; then
  if [[ ! -d "$ocr_models" || ! -f "$segmentation_model" ]]; then
    echo "Provide the prepared OCR models directory and the Selfie Segmentation landscape model." >&2
    exit 1
  fi
  for asset in "${vision_assets[@]:0:3}"; do
    if [[ ! -f "$ocr_models/$asset" ]]; then
      echo "Missing prepared OCR asset $asset." >&2
      exit 1
    fi
    ln -sfn "$(realpath "$ocr_models/$asset")" "$app_package/$asset"
  done
  ln -sfn "$(realpath "$segmentation_model")" \
    "$app_package/selfie_segmentation_landscape.tflite"
  detector_flags+=(--define=sample_shared_vision=enabled)
fi
if "$has_aot"; then
  mkdir -p "$app_package/npu_aot"
  for library in libLiteRtDispatch_Qualcomm.so libQnnHtp.so libQnnSystem.so \
      libQnnHtpV75Stub.so libQnnHtpV75Skel.so; do
    if [[ ! -f "$npu_library_dir/$library" ]]; then
      echo "Missing Qualcomm SM8650 runtime library $library" >&2
      exit 1
    fi
    ln -sfn "$npu_library_dir/$library" "$app_package/npu_aot/$library"
  done
  if ! "$needs_jit"; then
    apk_target="data_graph_camera_sm8650"
  fi
  apk_name="data-graph-camera-yolo26-sm8650.apk"
fi
if [[ "${DATA_GRAPH_ANDROID_WEBRTC:-0}" == 1 ]]; then
  apk_name="${apk_name%.apk}-webrtc.apk"
fi

"$ndk_tools/llvm-strip" --strip-unneeded -o "$build_dir/libdata_graph_sample.so" \
  "$CARGO_TARGET_DIR/aarch64-linux-android/release/libdata_graph_sample.so"
ln -sfn "$build_dir/libdata_graph_sample.so" \
  "$app_package/libdata_graph_sample.so"
# Package the same C++ runtime that the Android linker used.
"$ndk_tools/llvm-strip" --strip-debug -o "$app_package/libc++_shared.so" \
  "$ndk_tools/../sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"

startup_flags=(--output_user_root="$build_dir/bazel")
runtime_flags=()
if [[ -n "${JAVA_HOME:-}" ]]; then
  startup_flags+=(--server_javabase="$JAVA_HOME")
  runtime_flags+=(--java_runtime_version=local_jdk --tool_java_runtime_version=local_jdk)
fi
if [[ -n "${DATA_GRAPH_ANDROID_OPENCV_SOURCE_DIR:-}" ]]; then
  opencv_variant="$build_dir/opencv-arm64"
  bash "$sample_dir/build-opencv.sh" "$DATA_GRAPH_ANDROID_OPENCV_SOURCE_DIR" "$opencv_variant"
  runtime_flags+=(--override_repository=android_opencv="$opencv_variant/repository")
fi

cd "$workspace"
bazelisk "${startup_flags[@]}" build -c opt --config=android_arm64 --jobs=8 \
  --lockfile_mode=off ${runtime_flags[@]+"${runtime_flags[@]}"} \
  ${host_flags[@]+"${host_flags[@]}"} ${detector_flags[@]+"${detector_flags[@]}"} \
  ${webrtc_flags[@]+"${webrtc_flags[@]}"} "$@" "//android_sample:$apk_target"
install -m 0644 "bazel-bin/android_sample/$apk_target.apk" "$build_dir/$apk_name"
printf 'APK: %s\n' "$build_dir/$apk_name"
