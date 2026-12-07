// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cmath>
#include <memory>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "mediapipe/calculators/tensor/image_to_tensor_calculator.pb.h"
#include "mediapipe/calculators/tensor/image_to_tensor_converter.h"
#include "mediapipe/calculators/tensor/image_to_tensor_converter_opencv.h"
#include "mediapipe/calculators/tensor/image_to_tensor_utils.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/image.h"
#include "mediapipe/framework/formats/rect.pb.h"
#include "mediapipe/framework/formats/tensor.h"
#include "mediapipe/framework/port.h"
#include "mediapipe/framework/port/ret_check.h"
#include "mediapipe/framework/port/status_macros.h"

#if MEDIAPIPE_METAL_ENABLED || MEDIAPIPE_USE_WEBGPU || defined(__EMSCRIPTEN__)
#include "mediapipe/framework/subgraph.h"
#include "mediapipe/framework/tool/subgraph_expansion.h"
#endif

#if MEDIAPIPE_OPENGL_ES_VERSION >= MEDIAPIPE_OPENGL_ES_31
#include "mediapipe/gpu/gl_base.h"
#include "mediapipe/gpu/gl_calculator_helper.h"
#include "mediapipe/gpu/gpu_origin_utils.h"
#include "mediapipe/gpu/shader_util.h"
#endif

namespace mediapipe {
namespace {

constexpr int kWidth = 320;
constexpr int kHeight = 48;

#if MEDIAPIPE_METAL_ENABLED || MEDIAPIPE_USE_WEBGPU || defined(__EMSCRIPTEN__)
// Keep the existing native converter on platforms without the GLES crop path.
class DataOcrRecognitionInputCalculator : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(
      const CalculatorGraphConfig::Node& node) override {
    auto resized = node;
    resized.set_calculator("ImageToTensorCalculator");
    auto options = GetOptions<ImageToTensorCalculatorOptions>(node);
    options.set_output_tensor_width(kWidth);
    options.set_output_tensor_height(kHeight);
    options.set_border_mode(ImageToTensorCalculatorOptions::BORDER_ZERO);
    options.mutable_output_tensor_float_range()->set_min(-1);
    options.mutable_output_tensor_float_range()->set_max(1);
    *resized.mutable_options()->MutableExtension(
        ImageToTensorCalculatorOptions::ext) = options;
    return tool::MakeSingleNodeGraph(std::move(resized));
  }
};
REGISTER_MEDIAPIPE_GRAPH(DataOcrRecognitionInputCalculator);
#else
constexpr int kChannels = 3;

// PP-OCR fits each region to 48 px high and pads the unused width on the right
// with normalized zero. Stretching short words to the full width changes the
// glyph geometry used by the recognizer.
class DataOcrRecognitionInputCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Tag("IMAGE").Set<Image>();
    cc->Inputs().Tag("NORM_RECT").Set<NormalizedRect>();
    cc->Outputs().Tag("TENSORS").Set<std::vector<Tensor> >();
#if MEDIAPIPE_OPENGL_ES_VERSION >= MEDIAPIPE_OPENGL_ES_31
    return GlCalculatorHelper::UpdateContract(cc,
                                              /*request_gpu_as_optional=*/true);
#else
    return absl::OkStatus();
#endif
  }

  absl::Status Process(CalculatorContext* cc) override {
    const auto& image = cc->Inputs().Tag("IMAGE").Get<Image>();
    const auto& rect = cc->Inputs().Tag("NORM_RECT").Get<NormalizedRect>();
    auto roi = GetRoi(image.width(), image.height(), rect);
    ABSL_RETURN_IF_ERROR(ValidateRoi(roi));
    // The detector estimates compact text regions. Give the recognizer room
    // for ascenders and descenders while retaining the original output box.
    roi.width *= 1.06f;
    roi.height *= 1.36f;
    const int content_width =
        static_cast<int>(std::clamp(std::ceil(kHeight * roi.width / roi.height),
                                    1.0f, static_cast<float>(kWidth)));
    std::vector<Tensor> tensors;
    tensors.emplace_back(Tensor::ElementType::kFloat32,
                         Tensor::Shape({1, kHeight, kWidth, kChannels}));
    if (image.UsesGpu()) {
#if MEDIAPIPE_OPENGL_ES_VERSION >= MEDIAPIPE_OPENGL_ES_31
      ABSL_RETURN_IF_ERROR(
          ConvertGpu(cc, image, roi, content_width, tensors.front()));
#else
      return absl::UnimplementedError(
          "GPU OCR preparation requires OpenGL ES 3.1");
#endif
    } else {
      ABSL_RETURN_IF_ERROR(
          ConvertCpu(cc, image, roi, content_width, tensors.front()));
    }
    cc->Outputs().Tag("TENSORS").AddPacket(
        MakePacket<std::vector<Tensor> >(std::move(tensors))
            .At(cc->InputTimestamp()));
    return absl::OkStatus();
  }

  absl::Status Close(CalculatorContext*) override {
#if MEDIAPIPE_OPENGL_ES_VERSION >= MEDIAPIPE_OPENGL_ES_31
    if (program_ != 0) {
      return gl_.RunInGlContext([this] {
        glDeleteProgram(program_);
        glDeleteSamplers(1, &linear_sampler_);
        return absl::OkStatus();
      });
    }
#endif
    return absl::OkStatus();
  }

 private:
  absl::Status ConvertCpu(CalculatorContext* cc, const Image& image,
                          const RotatedRect& roi, int content_width,
                          Tensor& output) {
    if (!cpu_converter_) {
      ABSL_ASSIGN_OR_RETURN(
          cpu_converter_, CreateOpenCvConverter(cc, BorderMode::kZero,
                                                Tensor::ElementType::kFloat32));
    }
    if (content_width == kWidth) {
      return cpu_converter_->Convert(image, roi, -1, 1, 0, output);
    }
    Tensor resized(Tensor::ElementType::kFloat32,
                   {1, kHeight, content_width, kChannels});
    ABSL_RETURN_IF_ERROR(
        cpu_converter_->Convert(image, roi, -1, 1, 0, resized));
    const auto src = resized.GetCpuReadView();
    auto dst = output.GetCpuWriteView();
    const int content_row = content_width * kChannels;
    const int tensor_row = kWidth * kChannels;
    for (int row = 0; row < kHeight; ++row) {
      float* row_start = dst.buffer<float>() + row * tensor_row;
      std::copy_n(src.buffer<float>() + row * content_row, content_row,
                  row_start);
      std::fill(row_start + content_row, row_start + tensor_row, 0.0f);
    }
    return absl::OkStatus();
  }

  std::unique_ptr<ImageToTensorConverter> cpu_converter_;

#if MEDIAPIPE_OPENGL_ES_VERSION >= MEDIAPIPE_OPENGL_ES_31
  absl::Status InitializeProgram() {
    constexpr char kCropShader[] = R"(#version 310 es
precision highp float;
layout(local_size_x = 16, local_size_y = 4) in;
layout(std430, binding = 0) writeonly buffer OutputTensor { float pixels[]; };
uniform sampler2D source_image;
uniform mat4 crop_transform;
uniform ivec3 size;
uniform bool flip_y;

void main() {
  ivec2 pixel = ivec2(gl_GlobalInvocationID.xy);
  if (pixel.x >= size.x || pixel.y >= size.y) return;
  vec3 rgb = vec3(0.0);
  if (pixel.x < size.z) {
    vec2 in_crop = (vec2(pixel) + 0.5) / vec2(size.z, size.y);
    vec2 uv = (crop_transform * vec4(in_crop, 0.0, 1.0)).xy;
    if (flip_y) uv.y = 1.0 - uv.y;
    if (all(greaterThanEqual(uv, vec2(0.0))) && all(lessThanEqual(uv, vec2(1.0)))) {
      rgb = 2.0 * texture(source_image, uv).rgb - 1.0;
    }
  }
  int offset = (pixel.y * size.x + pixel.x) * 3;
  pixels[offset] = rgb.r;
  pixels[offset + 1] = rgb.g;
  pixels[offset + 2] = rgb.b;
}
)";
    GLuint shader = 0;
    RET_CHECK(GlhCompileShader(GL_COMPUTE_SHADER, kCropShader, &shader));
    program_ = glCreateProgram();
    glAttachShader(program_, shader);
    glDeleteShader(shader);
    RET_CHECK(GlhLinkProgram(program_));

    transform_ = glGetUniformLocation(program_, "crop_transform");
    size_ = glGetUniformLocation(program_, "size");
    glUseProgram(program_);
    glUniform1i(glGetUniformLocation(program_, "source_image"), 0);
    glUniform1i(glGetUniformLocation(program_, "flip_y"), flip_y_);
    glGenSamplers(1, &linear_sampler_);
    glSamplerParameteri(linear_sampler_, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glSamplerParameteri(linear_sampler_, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glSamplerParameteri(linear_sampler_, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glSamplerParameteri(linear_sampler_, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    return absl::OkStatus();
  }

  absl::Status ConvertGpu(CalculatorContext* cc, const Image& image,
                          const RotatedRect& roi, int content_width,
                          Tensor& output) {
    if (program_ == 0) {
      ABSL_RETURN_IF_ERROR(gl_.Open(cc));
      ABSL_ASSIGN_OR_RETURN(
          flip_y_,
          IsGpuOriginAtBottom(
              cc->Options<ImageToTensorCalculatorOptions>().gpu_origin()));
    }
    std::array<float, 16> transform;
    GetTransposedRotatedSubRectToRectTransformMatrix(
        roi, image.width(), image.height(), /*flip_horizontally=*/false,
        &transform);
    return gl_.RunInGlContext([&]() -> absl::Status {
      if (program_ == 0) {
        ABSL_RETURN_IF_ERROR(InitializeProgram());
      }
      auto source = gl_.CreateSourceTexture(image);
      RET_CHECK_EQ(source.target(), GL_TEXTURE_2D);
      auto destination =
          output.GetOpenGlBufferWriteView(Tensor::OpenGlBufferStorage::kPooled);
      glUseProgram(program_);
      glUniformMatrix4fv(transform_, 1, GL_FALSE, transform.data());
      glUniform3i(size_, kWidth, kHeight, content_width);
      glActiveTexture(GL_TEXTURE0);
      glBindTexture(GL_TEXTURE_2D, source.name());
      glBindSampler(0, linear_sampler_);
      glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, destination.name());
      glDispatchCompute(kWidth / 16, kHeight / 4, 1);
      glMemoryBarrier(GL_SHADER_STORAGE_BARRIER_BIT);
      glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, 0);
      glBindSampler(0, 0);
      glBindTexture(GL_TEXTURE_2D, 0);
      return absl::OkStatus();
    });
  }

  GlCalculatorHelper gl_;
  GLuint program_ = 0;
  GLuint linear_sampler_ = 0;
  GLint transform_ = -1;
  GLint size_ = -1;
  bool flip_y_ = false;
#endif
};
REGISTER_CALCULATOR(DataOcrRecognitionInputCalculator);
#endif

}  // namespace
}  // namespace mediapipe
