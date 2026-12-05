# Detection and tracking graphs

The MediaPipe graphs accept native frame packets. Link
`//data_mediapipe/vision:presets` into the host that initializes the graph.
Use the graph source as pbtxt or build the corresponding Bazel
`*_graph` target for a `.binarypb`. The host supplies its own camera, video
decoder, or rendering surface.

## Presets

There is one copy of each entry in [YOLO26](presets/yolo26) and
[SSD Lite](presets/ssd_lite).

| Layout | Detection | BoT-SORT | BoxTracker |
| --- | --- | --- | --- |
| Full frame | `detect.pbtxt` | `detect_botsort.pbtxt` | `detect_boxtracker.pbtxt` |
| SAHI | `sahi_detect.pbtxt` | `sahi_detect_botsort.pbtxt` | `sahi_detect_boxtracker.pbtxt` |

Each preset accepts `IMAGE:image`, an `ImageFrame` by default. Set
`DataGraphVisionOptions.gpu_input` for a GPU-capable build and submit a
`GpuBuffer` with the appropriate MediaPipe GPU resources. Use
`DataGraphVisionOptions.inference` to set a model path and, for YOLO26, the
LiteRT delegate. The default SSD model is supplied by MediaPipe. The YOLO26
entries use `yolo26n_batch1.tflite` for full-frame detection and
`yolo26n_batch2.tflite` for SAHI. Both layouts resize and normalize each crop
at the input dimensions reported by the model.

`DETECTIONS:detections` contains frame-normalized boxes after global NMS.
The tracking presets also publish `TRACKS:tracks` with stable `track_id`
values. They all publish `TILES:tiles`, `FRAME_SIZE:frame_size`,
`REFRESH:refresh`, and `OBSERVED_ROIS:observed_rois` at the source timestamp.
`TILES` contains the planned normalized rectangles. `OBSERVED_ROIS` contains
the effective pixel rectangles used for coordinate remapping and tracking.

## Compose your own graph

- [sahi_prepare.pbtxt](sahi_prepare.pbtxt) takes an image and a model path in
  `graph_options`. It publishes `TENSORS` and `BATCH_INFO` at matched batch
  timestamps, plus the tile rectangles, frame dimensions, and refresh flag at
  the source timestamp. The loaded TFLite model is available on the `MODEL`
  side packet. The default splits along the frame axis selected for the model
  aspect ratio with 15% overlap. Set `tile_grid { rows: 1 cols: 1 }` for a
  full-frame tile, set rows and columns for a regular grid, or provide
  `explicit_tiles` for custom rectangles. The model batch capacity controls
  how many tiles go into each invocation.
- [sahi_merge.pbtxt](sahi_merge.pbtxt) accepts one vector of detections per
  batch row and the original `BATCH_INFO`. It discards padding, projects
  valid rows to source coordinates, and emits a single result with class-aware
  NMS after the last batch. The output is an empty vector for a frame with no
  detections.
- [track_botsort.pbtxt](track_botsort.pbtxt) uses `FRAME_SIZE`, `DETECTIONS`,
  `OBSERVED_ROIS`, and `REFRESH` at every track timestamp. For full-frame
  detections pass one full-frame observed region and `REFRESH=true`, even
  when detections are empty. For a prediction-only frame pass `REFRESH=false`
  with explicit empty detection and region vectors. This tracker operates on
  boxes and geometry.
- [track_boxtracker.pbtxt](track_boxtracker.pbtxt) takes `IMAGE` and
  frame-normalized `DETECTIONS` with class IDs and scores. Feed consecutive
  video frames and a detection vector at each result timestamp. The GPU
  variant uses MediaPipe's optical-flow subgraph, which reads a downscaled
  frame back to the CPU.

## Native tests

Build from the sibling MediaPipe repository and add this repository's
`native` directory to the Bazel package path. Set both model paths to exercise
the YOLO26 presets and the two-batch tail fixture.

```sh
adapter_root="$(cd ../data-mediapipe && pwd)"
bazel test -c opt --define MEDIAPIPE_DISABLE_GPU=1 \
  --package_path="%workspace%:$adapter_root/native" \
  --test_env=DATA_GRAPH_YOLO26_BATCH1=/absolute/path/yolo26n_batch1.tflite \
  --test_env=DATA_GRAPH_YOLO26_BATCH2=/absolute/path/yolo26n_batch2.tflite \
  //data_mediapipe/vision:vision_graph_test
```
