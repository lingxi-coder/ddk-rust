// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/image.h"
#include "mediapipe/framework/port/android_trace_section.h"
#include "mediapipe/framework/port/ret_check.h"
#include "mediapipe/framework/port/status_macros.h"
#include "mediapipe/gpu/gl_base.h"
#include "mediapipe/gpu/gl_calculator_helper.h"
#include "mediapipe/gpu/gpu_buffer.h"
#include "mediapipe/gpu/shader_util.h"

namespace mediapipe {
namespace {

constexpr char kTextureVertex[] = R"(#version 300 es
uniform mat4 transform;
out vec2 uv;
void main() {
  vec2 p = vec2(float(gl_VertexID & 1), float(gl_VertexID >> 1));
  gl_Position = vec4(2.0 * p - 1.0, 0.0, 1.0);
  uv = (transform * vec4(p, 0.0, 1.0)).xy;
}
)";
constexpr char kTextureFragment[] = R"(
precision mediump float;
uniform TEXTURE_TYPE source_texture;
in vec2 uv;
out vec4 color;
void main() { color = texture(source_texture, uv); }
)";
constexpr std::array<float, 16> kIdentity{1, 0, 0, 0, 0, 1, 0, 0,
                                          0, 0, 1, 0, 0, 0, 0, 1};

// Draws in the helper's GL context. The source and destination views own the
// read/write fences. Only the caller holds a reference to the destination.
class TextureDraw {
 public:
  absl::Status Draw(GlCalculatorHelper& helper, const GlTexture& source,
                    const GlTexture& destination) {
    const bool external = source.target() == GL_TEXTURE_EXTERNAL_OES;
    if (program_ == 0) {
      const auto shader = absl::StrCat(
          "#version 300 es\n",
          external ? "#extension GL_OES_EGL_image_external_essl3 : require\n"
                     "#define TEXTURE_TYPE samplerExternalOES\n"
                   : "#define TEXTURE_TYPE sampler2D\n",
          kTextureFragment);
      GlhCreateProgram(kTextureVertex, shader.c_str(), 0, nullptr, nullptr,
                       &program_);
      RET_CHECK_NE(program_, 0) << "Could not build the shared vision shader";
      transform_ = glGetUniformLocation(program_, "transform");
      glUseProgram(program_);
      glUniform1i(glGetUniformLocation(program_, "source_texture"), 0);
      glGenVertexArrays(1, &vao_);
    }
    helper.BindFramebuffer(destination);
    glDisable(GL_BLEND);
    glDisable(GL_SCISSOR_TEST);
    glUseProgram(program_);
    glBindVertexArray(vao_);
    const auto* matrix = source.texture_transform();
    glUniformMatrix4fv(transform_, 1, GL_FALSE,
                       (matrix ? *matrix : kIdentity).data());
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(source.target(), source.name());
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glBindTexture(source.target(), 0);
    glBindVertexArray(0);
    // Detach so the framebuffer does not retain an old pooled texture.
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D,
                           0, 0);
    return absl::OkStatus();
  }

  void Close() {
    glDeleteProgram(program_);
    glDeleteVertexArrays(1, &vao_);
  }

 private:
  GLuint program_ = 0;
  GLuint vao_ = 0;
  GLint transform_ = -1;
};

// The CameraX OES name refers to a single mutable latch. Snapshot admitted
// frames to independently retained pooled textures before fanning them out.
// The preview still samples the original OES packet on its own GL context.
class SharedAnalysisFrameCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Index(0).Set<GpuBuffer>();
    cc->Outputs().Tag("DETECTION").Set<GpuBuffer>();
    cc->Outputs().Tag("AUXILIARY").Set<GpuBuffer>();
    return GlCalculatorHelper::UpdateContract(cc);
  }

  absl::Status Open(CalculatorContext* cc) override {
    cc->SetOffset(TimestampDiff(0));
    return helper_.Open(cc);
  }

  absl::Status Process(CalculatorContext* cc) override {
    const auto& input = cc->Inputs().Index(0).Value();
    auto& detection = cc->Outputs().Tag("DETECTION");
    const auto timestamp = cc->InputTimestamp();
    if (timestamp < next_shared_frame_) {
      detection.AddPacket(input);
      return absl::OkStatus();
    }
    next_shared_frame_ = timestamp + TimestampDiff(250000);

    const auto& frame = input.Get<GpuBuffer>();
    std::unique_ptr<GpuBuffer> snapshot;
    ABSL_RETURN_IF_ERROR(helper_.RunInGlContext([&]() -> absl::Status {
      auto source = helper_.CreateSourceTexture(frame);
      if (source.target() == GL_TEXTURE_2D) return absl::OkStatus();
      RET_CHECK_EQ(source.target(), GL_TEXTURE_EXTERNAL_OES);
      const AndroidTraceSection copy(
          AndroidTraceSection::Enabled()
              ? absl::StrCat("DG analysis frame copy ",
                             cc->InputTimestamp().Value())
                    .c_str()
              : nullptr);
      auto destination =
          helper_.CreateDestinationTexture(frame.width(), frame.height());
      ABSL_RETURN_IF_ERROR(draw_.Draw(helper_, source, destination));
      snapshot = destination.GetFrame<GpuBuffer>();
      return absl::OkStatus();
    }));
    auto shared = snapshot ? Adopt(snapshot.release()).At(timestamp) : input;
    detection.AddPacket(shared);
    cc->Outputs().Tag("AUXILIARY").AddPacket(std::move(shared));
    return absl::OkStatus();
  }

  absl::Status Close(CalculatorContext*) override {
    return helper_.RunInGlContext([this] {
      draw_.Close();
      return absl::OkStatus();
    });
  }

 private:
  GlCalculatorHelper helper_;
  TextureDraw draw_;
  Timestamp next_shared_frame_ = Timestamp::Min();
};
REGISTER_CALCULATOR(SharedAnalysisFrameCalculator);

// Exposes measurable mask values without downloading a full segmentation mask.
class SampleSegmentationSummaryCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Index(0).Set<Image>();
    cc->Outputs().Index(0).Set<std::vector<float>>();
    return GlCalculatorHelper::UpdateContract(cc);
  }

  absl::Status Open(CalculatorContext* cc) override { return helper_.Open(cc); }

  absl::Status Process(CalculatorContext* cc) override {
    const auto& mask = cc->Inputs().Index(0).Get<Image>();
    RET_CHECK(mask.UsesGpu());
    constexpr int kSide = 16;
    std::array<uint8_t, kSide * kSide * 4> pixels{};
    ABSL_RETURN_IF_ERROR(helper_.RunInGlContext([&]() -> absl::Status {
      auto source = helper_.CreateSourceTexture(mask.GetGpuBuffer());
      auto destination = helper_.CreateDestinationTexture(kSide, kSide);
      ABSL_RETURN_IF_ERROR(draw_.Draw(helper_, source, destination));
      // TextureDraw detaches its color target. Reattach it for the tiny
      // readback.
      helper_.BindFramebuffer(destination);
      glBindBuffer(GL_PIXEL_PACK_BUFFER, 0);
      glReadPixels(0, 0, kSide, kSide, GL_RGBA, GL_UNSIGNED_BYTE,
                   pixels.data());
      glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
                             GL_TEXTURE_2D, 0, 0);
      return absl::OkStatus();
    }));
    int foreground = 0;
    uint8_t peak = 0;
    for (std::size_t index = 0; index < pixels.size(); index += 4) {
      foreground += pixels[index] >= 128;
      peak = std::max(peak, pixels[index]);
    }
    cc->Outputs().Index(0).AddPacket(
        MakePacket<std::vector<float>>(
            std::vector<float>{static_cast<float>(foreground) / (kSide * kSide),
                               peak / 255.0f})
            .At(cc->InputTimestamp()));
    return absl::OkStatus();
  }

  absl::Status Close(CalculatorContext*) override {
    return helper_.RunInGlContext([this] {
      draw_.Close();
      return absl::OkStatus();
    });
  }

 private:
  GlCalculatorHelper helper_;
  TextureDraw draw_;
};
REGISTER_CALCULATOR(SampleSegmentationSummaryCalculator);

}  // namespace
}  // namespace mediapipe
