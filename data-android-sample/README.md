# Data Graph Camera for Android

The [WebRTC sample](browser/README.md) sends the composed detection preview
to a browser using H.264 and Firebase signaling.

The app opens the camera, detects objects in two overlapping cells, and tracks
them with BoT-SORT. The Rust `DataGraph` starts and stops the surface node.
CameraX and MediaPipe pass GPU frames in process.

```text
CameraX → SurfaceTexture ─┬─ camera texture ────────────────────────────┐
                          └─ tile plan → detection → merge → BoT-SORT ──┴─ GLES → SurfaceView
```

The sample uses the sibling `mediapipe` checkout's Android JNI framework,
`ExternalTextureConverter`, and `FrameProcessor`. The
[SSD Lite detector](../data-mediapipe/native/data_mediapipe/vision/ssd_detector.pbtxt)
reads the model input shape and chooses a horizontal or vertical split to fit
the oriented camera frame.
The two pixel-aligned cells overlap by 15% along the split axis. GPU
preprocessing crops and normalizes each cell at the model input size. The
bundled SSD Lite model takes one 320×320 RGB image per invocation, so both
cells use one persistent CPU interpreter with XNNPACK and two worker threads.
The accumulator projects both results into the camera frame. Non-maximum
suppression removes duplicate detections before tracking. Motion-only BoT-SORT
uses frame dimensions and the observed area, and publishes IDs in the tracked
detections on `vision_results`.

The surface graph limits preview and detection independently. On GLES drivers
that support external ESSL3 sampling, both branches read the latched camera
texture directly. The producer waits for MediaPipe's consumer fences before
latching another frame. The detector skips incoming frames when its in-flight
slots are full. Those slots allow one CPU job, or tile preparation for the
next frame alongside an NPU job. On the direct tracked YOLO GPU path, the
sample defaults to three slots for the latest prepared frame, GPU inference,
and post-processing. Low-memory devices use one slot by default. Set
`--ei gpu_max_in_flight 1` to select the single-slot mode explicitly. The
preview uses a separate shared GLES context. Drawing releases its camera read
after submitting the GLES fence. The presenter receives just the surface
generation, and the preview limiter allows one draw per swap.
On the direct GPU path, the preview context requests high priority where the
EGL driver supports it. The driver reports the granted priority at graph
startup, and drivers without the extension use their default priority.
[Surface graph](app/tiled_detection_surface.pbtxt)

The preview calculator draws the camera, cell boundaries, and the latest
matching tracks up to 300 ms old into the display Surface. Boxes use GLES
geometry and labels sample a glyph atlas uploaded at startup. The centered
`SurfaceView` preserves the oriented frame's aspect ratio and uses the same
viewport for the camera and annotations. [Preview calculator](app/tiled_preview_surface_calculator.cc)

## Build and run

- Install Rust 1.95, Bazelisk, and JDK 21. Set `JAVA_HOME` to the JDK 21 directory.
- Install Android SDK Platform 35 or later, Build Tools 35 or later, and NDK r28.
  Set `ANDROID_HOME` and `ANDROID_NDK_HOME` if the tools are outside the defaults in
  [build.sh](build.sh).
- Keep `data-graph`, `data-mediapipe`, and the `mediapipe` checkout next to
  `data-android-sample`. Set `DATA_GRAPH_ANDROID_MEDIAPIPE_DIR` to build
  against a MediaPipe checkout at a different path.

From the `data-android-sample` directory, run:

```sh
rustup target add aarch64-linux-android --toolchain 1.95.0
./build.sh
adb install -r target/android/data-graph-camera.apk
adb shell am start -n org.lingxi.datagraph.camera/.MainActivity
```

Use an arm64 device with a camera and OpenGL ES 3.1. Grant camera permission,
point the camera at a person or a common object, and look for two cyan cell
outlines and the tracked boxes on the preview. Going to the background
releases the session. Returning to the app opens it again.

Select a [vision preset](../data-mediapipe/native/data_mediapipe/vision/README.md)
when starting the app.

| Intent extra | Values |
| --- | --- |
| `detector` | `yolo26`, `ssd_lite` |
| `tile_mode` | `single`, `sahi` |
| `tracker` | `none`, `botsort`, `boxtracker` |

The direct YOLO GPU path exposes independent switches for performance testing.

| Intent extra | What it controls |
| --- | --- |
| `--ez gpu_preparation_pacing true` | Admit frames for GPU tiling as the next inference slot approaches. This uses the three-slot GPU path. |
| `--ez gpu_inference_affinity true` | Prefer the available performance cores for the native inference thread. Optional `--es gpu_inference_cores 4,5,6,7` overrides the detected IDs on a device with those cores. |
| `--es gpu_precision fp16` | Request FP16 for the GPU delegate. The other values are `default` and `fp32`. Explicit precision modes have separate shader cache entries. |
| `--ez gpu_preview_priority false` | Use the driver's default priority for the preview GL context. |

```sh
adb shell am force-stop org.lingxi.datagraph.camera
adb shell am start -n org.lingxi.datagraph.camera/.MainActivity \
  --es detector yolo26 --es tile_mode single --es tracker botsort
```

YOLO26 builds include SSD Lite and select YOLO26 by default. When both YOLO26
models are bundled, the default is dual-cell SAHI with BoT-SORT. A YOLO26 build
with only the batch-1 model defaults to a single full-frame cell. The
BoxTracker preset converts the camera texture before GPU downscaling and
includes a CPU readback for optical flow.

The debug APK ran in Android's page-size compatibility mode on the 16 KB
emulator used for testing.

## Shared GPU frames for OCR, detection and segmentation

Prepare the [PP-OCRv5 assets](../data-ocr/README.md#prepare-the-models) and get
the [MediaPipe landscape segmentation model](https://storage.googleapis.com/mediapipe-assets/selfie_segmentation_landscape.tflite).
Set both asset paths when building with the two YOLO26 models.

```sh
DATA_GRAPH_ANDROID_OCR_MODELS_DIR=/absolute/path/to/prepared/ocr/models \
DATA_GRAPH_ANDROID_SEGMENTATION_MODEL=/absolute/path/to/selfie_segmentation_landscape.tflite \
DATA_GRAPH_YOLO26_MODEL=/absolute/path/to/yolo26n_batch2.tflite \
DATA_GRAPH_YOLO26_SINGLE_MODEL=/absolute/path/to/yolo26n_batch1.tflite \
./build.sh
adb install -r target/android/data-graph-camera-yolo26.apk
adb shell am start -n org.lingxi.datagraph.camera/.MainActivity --ez frame_stats true
```

The preview reads the camera's OES texture directly. At most once every
250 ms, the graph draws a detector-admitted OES frame into a pooled 2D GPU
texture. YOLO26 and person segmentation hold references to that same texture.
OCR uses the same texture when its 750 ms sampling interval allows. The other
detection frames keep the direct OES path. A retained 2D input can skip the
full-frame draw. Each branch prepares tensors at its own model size and keeps
the original camera timestamp.

Frame retention, segmentation and OCR use separate GL contexts. The preview
can release the camera buffer while analysis continues. OCR and segmentation
each allow one active frame and skip incoming frames while busy. The Android
sample runs OCR inference on the GPU. The recognition crop leaves room around
the detected text, preserves its aspect ratio up to the model's 320-pixel
width, and pads the remaining width on the right. The status overlay shows
recognized text, object count and foreground coverage.
Segmentation calculates coverage from a 16×16 GPU mask sample.

Use `--ez shared_vision false` on the same APK for a detection-only run.
Perfetto marks each retained full-frame draw as `DG analysis frame copy` and
each branch result with its camera timestamp. The draw count excludes model
input resizes and the preview render into the display Surface.

## YOLO26 inference with LiteRT

The [YOLO26 detector](../data-mediapipe/native/data_mediapipe/vision/yolo26_detector.pbtxt)
accepts float32 NHWC `[N, 640, 640, 3]`. A single full-frame cell uses `N=1`.
The default SAHI layout packs two cells into one invocation with `N=2`.
The portable head returns `[N, 84, 8400]`. The compact head returns float32
`[N, 5, 8400]` with boxes and best scores, plus int32 `[N, 8400]` with class
IDs. Both heads use the same MediaPipe decoder and coordinate remapping.

The YOLO26 graph tries NPU, then GPU, then CPU. An initialization or inference
failure advances to the next backend. The graph retries the same batch on a
working backend and uses it for later frames. GPU and CPU use the portable
TFLite model. GPU inference uses OpenGL with the plugin from the LiteRT
revision pinned by MediaPipe. CPU inference uses XNNPACK with two threads.
The NPU attempt requires a compatible Qualcomm runtime and model or compiler
plugin.

Export the model with Ultralytics 8.4.82, whose TFLite exporter accepts NHWC
inputs. Place the 80 class names in index order in a `.labels.txt` file next to
the exported `.tflite`, using the same basename.

```python
from pathlib import Path
from ultralytics import YOLO

model = YOLO("yolo26n.pt")
exported = Path(model.export(
    format="tflite", imgsz=640, batch=1, dynamic=False, end2end=False, nms=False,
))
exported.with_suffix(".labels.txt").write_text(
    "".join(f"{model.names[i]}\n" for i in range(80))
)
```

Export from separate working directories with `batch=1` and `batch=2` to
keep both sets of files. Use the same weights and label order for both.

For SM8650, use the arm64 Qualcomm compiler and dispatch plugins from
`litert-npu-runtime-qualcomm:2.4.1` and the matching QAIRT Android libraries for
Hexagon V75. The NPU build uses the bundled MediaPipe LiteRT runtime and loads
the plugins from the app's native library directory. The YOLO26 APK requires
Android API 26 so the native graph can use AHardwareBuffer.

```sh
DATA_GRAPH_YOLO26_MODEL=/absolute/path/yolo26n_batch2.tflite \
DATA_GRAPH_YOLO26_SINGLE_MODEL=/absolute/path/yolo26n_batch1.tflite \
DATA_GRAPH_NPU_LIB_DIR=/absolute/path/qualcomm-v75 \
./build.sh
adb install -r target/android/data-graph-camera-yolo26.apk
adb shell am start -n org.lingxi.datagraph.camera/.MainActivity
```

For a GPU or CPU reference, force-stop the sample and launch it with
`--es accelerator gpu` or `--es accelerator cpu`. The GPU override can still
fall back to CPU. Logcat reports `LiteRT inference backend` after the first
successful inference on each backend.

The regular NPU build stores compiled models in the app's private code cache.
LiteRT validates cached artifacts against the model, compiler and device
configuration. The cache keeps two configurations per model and up to 64 MiB
in total.

Before compiling the SM8650 model, use FlatBuffers (`flatc`) and the LiteRT
TFLite schema to add `REDUCE_MAX` and `ARG_MAX` to the exported head. The
script preserves the input and box tensors and packs one best score and class
per anchor into the output. Compile the compact model for SM8650 with the
matching Qualcomm runtime. Keep the original model and its label file for GPU
and CPU execution.

```sh
python3 compact_yolo26_head.py \
  --schema /absolute/path/to/litert/tflite/converter/schema/schema.fbs \
  /absolute/path/yolo26n_batch1.tflite /absolute/path/yolo26n_batch1_compact.tflite
```

On a Linux x86-64 host with LiteRT 2.4.1 and the matching Qualcomm SDK, use
the host `apply_plugin_main` and target `SM8650`. Repeat with the batch-2
compact model to build its matching context.

```sh
LD_LIBRARY_PATH=/absolute/path/QAIRT/lib/x86_64-linux-clang \
  /absolute/path/litert/tools/apply_plugin_main \
  --cmd apply --libs /absolute/path/litert/vendors/qualcomm/compiler \
  --soc_manufacturer Qualcomm --soc_model SM8650 \
  --model /absolute/path/yolo26n_batch1_compact.tflite \
  -o /absolute/path/yolo26n_batch1_sm8650.tflite
```

```sh
DATA_GRAPH_YOLO26_MODEL=/absolute/path/yolo26n_batch2.tflite \
DATA_GRAPH_YOLO26_SINGLE_MODEL=/absolute/path/yolo26n_batch1.tflite \
DATA_GRAPH_SM8650_MODEL=/absolute/path/yolo26n_batch2_sm8650.tflite \
DATA_GRAPH_SM8650_SINGLE_MODEL=/absolute/path/yolo26n_batch1_sm8650.tflite \
DATA_GRAPH_NPU_LIB_DIR=/absolute/path/qualcomm-v75 \
./build.sh
adb install -r target/android/data-graph-camera-yolo26-sm8650.apk
```

The SM8650 package contains the precompiled model, the portable model and the
runtime libraries needed to load the compiled context. On other SoCs it starts
with GPU inference and falls back to CPU when needed.

To build with the smaller OpenCV library, set
`DATA_GRAPH_ANDROID_OPENCV_SOURCE_DIR` to an OpenCV 4.12.0 source checkout and
run `build.sh` with CMake and Ninja installed. The library contains the core,
image processing, feature extraction, calibration and video tracking modules
used by the sample. [OpenCV build options](https://docs.opencv.org/4.12.0/db/d05/tutorial_config_reference.html)

The GLES tile writer can write the batch into an AHardwareBuffer. The NPU
runner waits on the GLES fence and binds the same allocation as a DMA-BUF.
LiteRT keeps the two output slots registered. The YOLO decoder reads a leased
view and returns the slot to the pool when downstream packets release it.
An input fence timeout drops the affected batch. BoT-SORT advances with a
prediction for a frame with no observed tiles, and LiteRT keeps the NPU runner
for the next batch.

Use `--ez profile_io true` to log detector I/O copies and stage timings.
Use `--ez profile_qnn true` to enable QNN INFO logs for a diagnostic run.
Add `--ez copy_detector_io true` to measure the managed-copy path with the same
model and NPU. Use `--ei test_npu_input_fence_timeout_after 135` to exercise one
100 ms timeout on the 135th NPU input fence wait.

For camera and display measurements, launch with
`--ez copy_surface_pipeline true` to select the original conversion and
overlay path. Use `--ez copy_camera_texture true` to retain the conversion
and draw directly to the Surface. With external-texture input, the converter
holds one camera frame until its graph consumers release it. The preview
renderer consumes that frame directly and reads the latest completed annotation
snapshot on its dedicated GL context. The copied camera path uses a bounded
preview queue. Perfetto traces include camera submission, EGL window binding,
overlay draw and Surface swap, plus the GPU input fence, LiteRT run, YOLO output
view, score scan, detection materialization, NMS and BoT-SORT.

To measure preview and detection rates, launch with `--ez frame_stats true`
and read the sample's logs.

```sh
adb logcat -d -s DataGraphCamera MediaPipeSurfaceNode
```

Look for `Data Graph surface: starting`, `First preview frame`, and
`Graph FPS`. Sending the app to the background logs
`Data Graph surface: stopped`.
