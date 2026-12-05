#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

opencv_source="$(cd "$1" && pwd -P)"
variant_dir="$2"
sample_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
opencv_rules="$sample_dir/../../../mediapipe/third_party/opencv_android.BUILD"
version_header="$opencv_source/modules/core/include/opencv2/core/version.hpp"
if ! grep -Eq '^#define CV_VERSION_MAJOR +4$' "$version_header" ||
   ! grep -Eq '^#define CV_VERSION_MINOR +12$' "$version_header" ||
   ! grep -Eq '^#define CV_VERSION_REVISION +0$' "$version_header"; then
  echo "Use OpenCV 4.12.0 sources to match the sample's Android SDK." >&2
  exit 1
fi

opencv_build="$variant_dir/opencv-build"
opencv_repository="$variant_dir/repository"
cmake -S "$opencv_source" -B "$opencv_build" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 -DANDROID_STL=c++_shared \
  -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_LIST=calib3d,video,world -DBUILD_SHARED_LIBS=ON -DBUILD_opencv_world=ON \
  -DBUILD_JAVA=OFF -DBUILD_opencv_java=OFF -DBUILD_opencv_dnn=OFF \
  -DBUILD_ANDROID_PROJECTS=OFF -DBUILD_ANDROID_EXAMPLES=OFF \
  -DBUILD_TESTS=OFF -DBUILD_PERF_TESTS=OFF -DBUILD_EXAMPLES=OFF -DBUILD_opencv_apps=OFF \
  -DWITH_OPENCL=OFF -DWITH_ITT=OFF -DWITH_ADE=OFF -DWITH_IPP=OFF -DWITH_EIGEN=OFF \
  -DWITH_JPEG=OFF -DWITH_TIFF=OFF -DWITH_WEBP=OFF -DWITH_OPENJPEG=OFF \
  -DWITH_JASPER=OFF -DWITH_PNG=OFF -DWITH_OPENEXR=OFF -DWITH_AVIF=OFF \
  -DWITH_KLEIDICV=OFF -DWITH_PROTOBUF=OFF
cmake --build "$opencv_build" --target opencv_world --parallel "${DATA_GRAPH_OPENCV_JOBS:-8}"
cmake --install "$opencv_build" --prefix "$opencv_repository" --component libs --strip
cmake --install "$opencv_build" --prefix "$opencv_repository" --component dev

test -f "$opencv_repository/sdk/native/libs/arm64-v8a/libopencv_world.so"
test -f "$opencv_repository/sdk/native/jni/include/opencv2/core.hpp"
# MediaPipe's video header also includes the video I/O declarations.
cp -R "$opencv_source/modules/videoio/include/opencv2/." \
  "$opencv_repository/sdk/native/jni/include/opencv2/"
# Keep MediaPipe's repository targets and package the narrower shared library.
sed 's/OPENCV_LIBRARY_NAME = "libopencv_java4.so"/OPENCV_LIBRARY_NAME = "libopencv_world.so"/' \
  "$opencv_rules" > "$opencv_repository/BUILD.bazel"
printf 'workspace(name = "android_opencv")\n' > "$opencv_repository/WORKSPACE"
