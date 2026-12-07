# Data OCR

Data OCR runs PP-OCRv5 text detection and recognition in one native MediaPipe
graph. It returns text, confidence, and boxes normalized to the input image.
`DataGraphPpOcr` processes every input. `DataGraphLivePpOcr` admits one frame at
a time with no pending queue, so OCR can skip frames when the camera is faster.

## Prepare the models

Download `ppocr_det_fp16.tflite`, `ppocr_rec_fp32.tflite`, and `ppocrv5_dict.txt`
from the pinned [LiteRT Community PP-OCRv5 release](https://huggingface.co/litert-community/PP-OCRv5-LiteRT/tree/f4bcc36c81910abb1acf2401d07a570e6fa37a32).
These upstream assets use Apache-2.0. `prepare_models.py` checks their hashes
and adapts them to MediaPipe's RGB NHWC tensors. It preserves the detector weights,
applies the detector's channel normalization in the model, and exports only the
recognizer's token IDs and scores for CTC decoding.

```sh
python -m pip install ai-edge-litert flatbuffers numpy
python prepare_models.py /path/to/source-assets models
```

## Share an image across native branches

Link `//data_ocr:live_ocr` into the same MediaPipe binary that runs detection
and segmentation. The [shared GPU example](native/data_ocr/shared_vision_gpu.pbtxt)
links the existing YOLO26 + BoT-SORT and Selfie Segmentation graphs through
`//data_ocr:shared_vision_gpu`. Each branch subscribes to the same GPU buffer.
`ToImageCalculator` wraps the buffer for OCR while preserving its storage.
Each branch has its own admission limit and returns results at the original
frame timestamp. The OCR result is `std::vector<mediapipe::Detection>` with
recognized text in `label`, confidence in `score`, and bounds in `location_data`.

Supply the three prepared OCR paths as string side packets. The example uses
`yolo26n_batch2.tflite` and the stock MediaPipe Selfie Segmentation assets.
Set the integer `segmentation_model_selection` to `0` for the general model or
`1` for the landscape model.

```protobuf
node {
  calculator: "DataGraphLivePpOcr"
  input_stream: "IMAGE:camera_image"
  input_side_packet: "DETECTOR_PATH:ocr_detector_path"
  input_side_packet: "RECOGNIZER_PATH:ocr_recognizer_path"
  input_side_packet: "DICTIONARY_PATH:ocr_dictionary_path"
  output_stream: "TEXT:ocr_regions"
  options {
    [mediapipe.DataOcrOptions.ext] {
      delegate { litert { gpu { backend: OPENGL } } }
    }
  }
}
```

The shared GPU example targets Android OpenGL. Use a GPU-backed `Image` with
shared storage such as a leased 2D texture. Set `gpu_origin: TOP_LEFT` when the
source uses that origin. OCR reads the frame again to crop text after detection,
so the producer must keep the buffer valid until cropping completes. A single
mutable Camera OES texture has a different lifetime and is outside this input
contract.
Model resizing creates tensors, and the OCR calculators read the detector mask
and compact recognition output. Boxes are axis-aligned, and each image processes
up to the 16 highest-scoring text regions.

## Use the Data Graph node

Build the native library from the sibling MediaPipe checkout. OpenCV must be
available to that checkout's Bazel configuration.

```sh
ddk_root="$(cd .. && pwd -P)"
(
  cd "$ddk_root/mediapipe"
  bazelisk build -c opt --define MEDIAPIPE_DISABLE_GPU=1 \
    --package_path="%workspace%:$ddk_root/data-mediapipe/native:$ddk_root/data-ocr/native" \
    //data_ocr:libdata_ocr_session.so
)
cargo run --locked --example ocr_node -- \
  "$ddk_root/mediapipe/bazel-bin/data_ocr/libdata_ocr_session.so" models image.png
```

`OcrNode` uses the `image` and `ocr` channels by default. Each input is a timed
packet whose value is a base64 JPEG or PNG. The matching output packet contains
an `OcrResult`. `OcrNode::open_session()` keeps a native graph open across images.
Use the native `IMAGE` input for shared live camera frames.
