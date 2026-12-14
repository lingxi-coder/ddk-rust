// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "absl/log/absl_log.h"
#include "absl/status/status.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/detection.pb.h"
#include "mediapipe/framework/formats/location_data.pb.h"
#include "mediapipe/framework/formats/rect.pb.h"
#include "mediapipe/framework/formats/tensor.h"
#include "mediapipe/framework/port/opencv_imgproc_inc.h"
#include "mediapipe/framework/port/status_macros.h"
#include "mediapipe/framework/resources.h"
#include "mediapipe/util/tflite/tflite_model_loader.h"

namespace mediapipe {
namespace {

using Rects = std::vector<NormalizedRect>;
using TextRegions = std::vector<Detection>;
using Padding = std::array<float, 4>;

constexpr int kMaxTextRegions = 16;
constexpr int kClasses = 18385;

class DataOcrLoadModelsCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->InputSidePackets().Index(0).Set<std::string>();
    cc->InputSidePackets().Index(1).Set<std::string>();
    cc->OutputSidePackets().Index(0).Set<TfLiteModelPtr>();
    cc->OutputSidePackets().Index(1).Set<TfLiteModelPtr>();
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext *cc) override {
    for (int i = 0; i < 2; ++i) {
      ABSL_ASSIGN_OR_RETURN(
          auto model, TfLiteModelLoader::LoadFromPath(
                          cc->GetResources(),
                          cc->InputSidePackets().Index(i).Get<std::string>(),
                          /*try_mmap=*/true));
      cc->OutputSidePackets().Index(i).Set(std::move(model));
    }
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *) override {
    return absl::OkStatus();
  }
};
REGISTER_CALCULATOR(DataOcrLoadModelsCalculator);

// Implements the PP-OCRv5 model card's connected-components postprocessing.
// Only the model's probability map is read back. Padding comes from the image
// converter and is used to return each box in original-image coordinates.
class DataOcrRegionsCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->Inputs().Tag("TENSORS").Set<std::vector<Tensor>>();
    cc->Inputs().Tag("PADDING").Set<Padding>();
    cc->Outputs().Index(0).Set<Rects>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *cc) override {
    const auto &tensors =
        cc->Inputs().Tag("TENSORS").Get<std::vector<Tensor>>();
    const auto &padding = cc->Inputs().Tag("PADDING").Get<Padding>();
    if (tensors.size() != 1 ||
        tensors[0].element_type() != Tensor::ElementType::kFloat32 ||
        tensors[0].shape().dims != std::vector<int>{1, 1, 640, 640}) {
      return absl::InvalidArgumentError(
          "OCR detector must output [1,1,640,640] float32");
    }
    const float content_width = 1.0f - padding[0] - padding[2];
    const float content_height = 1.0f - padding[1] - padding[3];
    if (content_width <= 0 || content_height <= 0) {
      return absl::InvalidArgumentError(
          "invalid OCR detector letterbox padding");
    }

    const auto view = tensors[0].GetCpuReadView();
    const cv::Mat probability(640, 640, CV_32FC1,
                              const_cast<float *>(view.buffer<float>()));
    cv::Mat mask, labels, stats, centroids;
    cv::compare(probability, 0.3f, mask, cv::CMP_GT);
    const int count = cv::connectedComponentsWithStats(
        mask, labels, stats, centroids, /*connectivity=*/8, CV_32S);
    std::vector<double> sums(count, 0);
    for (int y = 0; y < probability.rows; ++y) {
      const float *row = probability.ptr<float>(y);
      const int *ids = labels.ptr<int>(y);
      for (int x = 0; x < probability.cols; ++x) {
        if (ids[x] > 0) sums[ids[x]] += row[x];
      }
    }

    std::vector<std::pair<float, NormalizedRect>> candidates;
    for (int i = 1; i < count; ++i) {
      const int *component = stats.ptr<int>(i);
      const int width = component[cv::CC_STAT_WIDTH];
      const int height = component[cv::CC_STAT_HEIGHT];
      const float score = sums[i] / component[cv::CC_STAT_AREA];
      if (width < 6 || height < 6 || score < 0.5f) continue;
      const int margin =
          std::clamp(static_cast<int>(0.35f * std::min(width, height)), 2, 24);
      const auto to_x = [&](int x) {
        return std::clamp((x / 640.0f - padding[0]) / content_width, 0.0f,
                          1.0f);
      };
      const auto to_y = [&](int y) {
        return std::clamp((y / 640.0f - padding[1]) / content_height, 0.0f,
                          1.0f);
      };
      const int x = component[cv::CC_STAT_LEFT];
      const int y = component[cv::CC_STAT_TOP];
      const float left = to_x(x - margin);
      const float right = to_x(x + width + margin);
      const float top = to_y(y - margin);
      const float bottom = to_y(y + height + margin);
      if (right <= left || bottom <= top) continue;
      auto &rect = candidates.emplace_back(score, NormalizedRect{}).second;
      rect.set_x_center((left + right) / 2);
      rect.set_y_center((top + bottom) / 2);
      rect.set_width(right - left);
      rect.set_height(bottom - top);
    }
    if (candidates.size() > kMaxTextRegions) {
      std::partial_sort(candidates.begin(),
                        candidates.begin() + kMaxTextRegions, candidates.end(),
                        [](const auto &lhs, const auto &rhs) {
                          return lhs.first > rhs.first;
                        });
      candidates.resize(kMaxTextRegions);
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const auto &lhs, const auto &rhs) {
                const auto &a = lhs.second;
                const auto &b = rhs.second;
                if (a.y_center() != b.y_center())
                  return a.y_center() < b.y_center();
                return a.x_center() < b.x_center();
              });
    Rects regions;
    regions.reserve(candidates.size());
    for (auto &candidate : candidates)
      regions.push_back(std::move(candidate.second));
    cc->Outputs().Index(0).AddPacket(
        MakePacket<Rects>(std::move(regions)).At(cc->InputTimestamp()));
    return absl::OkStatus();
  }
};
REGISTER_CALCULATOR(DataOcrRegionsCalculator);

class DataOcrCtcCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->InputSidePackets().Index(0).Set<std::string>();
    cc->Inputs().Tag("TENSORS").Set<std::vector<Tensor>>();
    cc->Inputs().Tag("RECT").Set<NormalizedRect>();
    cc->Outputs().Index(0).Set<Detection>();
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext *cc) override {
    ABSL_ASSIGN_OR_RETURN(
        auto file, cc->GetResources().Get(
                       cc->InputSidePackets().Index(0).Get<std::string>()));
    std::istringstream lines(std::move(*file).ReleaseOrCopyAsString());
    dictionary_.emplace_back();  // CTC blank is class zero.
    for (std::string line; std::getline(lines, line);) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      dictionary_.push_back(std::move(line));
    }
    dictionary_.emplace_back(" ");
    if (dictionary_.size() != kClasses) {
      return absl::InvalidArgumentError(
          "OCR dictionary must match the 18385-class recognizer");
    }
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *cc) override {
    const auto &tensors =
        cc->Inputs().Tag("TENSORS").Get<std::vector<Tensor>>();
    const auto &rect = cc->Inputs().Tag("RECT").Get<NormalizedRect>();
    if (tensors.size() != 2 ||
        tensors[0].element_type() != Tensor::ElementType::kInt32 ||
        tensors[1].element_type() != Tensor::ElementType::kFloat32 ||
        tensors[0].shape().dims != std::vector<int>{1, 40} ||
        tensors[0].shape().dims != tensors[1].shape().dims) {
      return absl::InvalidArgumentError(
          "OCR recognizer must output [1,40] ids and scores");
    }
    const auto ids = tensors[0].GetCpuReadView();
    const auto scores = tensors[1].GetCpuReadView();
    std::string text;
    int previous = 0;
    float confidence = 0;
    int characters = 0;
    for (int i = 0; i < 40; ++i) {
      const int id = ids.buffer<int32_t>()[i];
      const float score = scores.buffer<float>()[i];
      if (id < 0 || id >= kClasses || !std::isfinite(score)) {
        ABSL_LOG_FIRST_N(WARNING, 3)
            << "Dropping OCR region with invalid recognizer output";
        Detection dropped;
        dropped.add_label("");
        cc->Outputs().Index(0).AddPacket(
            MakePacket<Detection>(std::move(dropped)).At(cc->InputTimestamp()));
        return absl::OkStatus();
      }
      if (id != 0 && id != previous) {
        text += dictionary_[id];
        confidence += std::clamp(score, 0.0f, 1.0f);
        ++characters;
      }
      previous = id;
    }

    Detection detection;
    detection.add_label(std::move(text));
    detection.add_score(characters ? confidence / characters : 0.0f);
    auto *location = detection.mutable_location_data();
    location->set_format(LocationData::RELATIVE_BOUNDING_BOX);
    auto *box = location->mutable_relative_bounding_box();
    box->set_xmin(rect.x_center() - rect.width() / 2);
    box->set_ymin(rect.y_center() - rect.height() / 2);
    box->set_width(rect.width());
    box->set_height(rect.height());
    cc->Outputs().Index(0).AddPacket(
        MakePacket<Detection>(std::move(detection)).At(cc->InputTimestamp()));
    return absl::OkStatus();
  }

 private:
  std::vector<std::string> dictionary_;
};
REGISTER_CALCULATOR(DataOcrCtcCalculator);

// EndLoop emits only a bound on an empty batch. The detector's region packet
// acts as a tick so a blank image still releases its live-branch slot.
class DataOcrFinishCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract *cc) {
    cc->Inputs().Tag("REGIONS").Set<Rects>();
    cc->Inputs().Tag("WORDS").Set<TextRegions>();
    cc->Outputs().Index(0).Set<TextRegions>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext *cc) override {
    TextRegions output;
    if (!cc->Inputs().Tag("WORDS").IsEmpty()) {
      for (const auto &region : cc->Inputs().Tag("WORDS").Get<TextRegions>()) {
        if (!region.label(0).empty()) output.push_back(region);
      }
    }
    cc->Outputs().Index(0).AddPacket(
        MakePacket<TextRegions>(std::move(output)).At(cc->InputTimestamp()));
    return absl::OkStatus();
  }
};
REGISTER_CALCULATOR(DataOcrFinishCalculator);

}  // namespace
}  // namespace mediapipe
