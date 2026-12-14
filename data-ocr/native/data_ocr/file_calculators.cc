// SPDX-License-Identifier: Apache-2.0

#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "google/protobuf/struct.pb.h"
#include "google/protobuf/util/json_util.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/detection.pb.h"
#include "mediapipe/framework/formats/image.h"
#include "mediapipe/framework/formats/image_frame.h"
#include "mediapipe/framework/formats/image_frame_opencv.h"
#include "mediapipe/framework/formats/location_data.pb.h"
#include "mediapipe/framework/port/opencv_imgcodecs_inc.h"
#include "mediapipe/framework/port/opencv_imgproc_inc.h"
#include "mediapipe/framework/port/status_macros.h"

namespace mediapipe {
namespace {

using TextRegions = std::vector<Detection>;

// This decoder is used by the encoded-file entry point. Native graphs feed
// their Image packet straight to DataGraphPpOcr instead.
class DataOcrDecodeImageCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->Inputs().Index(0).Set<std::string>();
    cc->Outputs().Index(0).Set<Image>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *cc) override {
    const auto &bytes = cc->Inputs().Index(0).Get<std::string>();
    if (bytes.empty() || bytes.size() > std::numeric_limits<int>::max()) {
      return absl::InvalidArgumentError("invalid encoded image size");
    }
    try {
      const cv::Mat encoded(1, static_cast<int>(bytes.size()), CV_8UC1,
                            const_cast<char *>(bytes.data()));
      const cv::Mat bgr = cv::imdecode(encoded, cv::IMREAD_COLOR);
      if (bgr.empty()) {
        return absl::InvalidArgumentError("could not decode the image");
      }
      auto frame =
          std::make_shared<ImageFrame>(ImageFormat::SRGB, bgr.cols, bgr.rows);
      cv::Mat rgb = formats::MatView(frame.get());
      cv::cvtColor(bgr, rgb, cv::COLOR_BGR2RGB);
      cc->Outputs().Index(0).AddPacket(
          MakePacket<Image>(std::move(frame)).At(cc->InputTimestamp()));
    } catch (const cv::Exception &) {
      return absl::InvalidArgumentError("OpenCV could not decode the image");
    }
    return absl::OkStatus();
  }
};
REGISTER_CALCULATOR(DataOcrDecodeImageCalculator);

class DataOcrToJsonCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->Inputs().Index(0).Set<TextRegions>();
    cc->Outputs().Index(0).Set<std::string>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *cc) override {
    google::protobuf::Struct result;
    auto &fields = *result.mutable_fields();
    auto *regions = fields["regions"].mutable_list_value();
    std::string text;
    for (const auto &detection : cc->Inputs().Index(0).Get<TextRegions>()) {
      if (!text.empty()) text += '\n';
      text += detection.label(0);
      const auto &box = detection.location_data().relative_bounding_box();
      auto &region =
          *regions->add_values()->mutable_struct_value()->mutable_fields();
      region["text"].set_string_value(detection.label(0));
      region["confidence"].set_number_value(detection.score(0));
      auto &bounds = *region["bounds"].mutable_struct_value()->mutable_fields();
      bounds["left"].set_number_value(box.xmin());
      bounds["top"].set_number_value(box.ymin());
      bounds["width"].set_number_value(box.width());
      bounds["height"].set_number_value(box.height());
    }
    fields["text"].set_string_value(std::move(text));
    std::string json;
    ABSL_RETURN_IF_ERROR(
        google::protobuf::util::MessageToJsonString(result, &json));
    cc->Outputs().Index(0).AddPacket(
        MakePacket<std::string>(std::move(json)).At(cc->InputTimestamp()));
    return absl::OkStatus();
  }
};
REGISTER_CALCULATOR(DataOcrToJsonCalculator);

}  // namespace
}  // namespace mediapipe
