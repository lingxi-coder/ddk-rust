// Copyright 2026 The MediaPipe Authors.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/cleanup/cleanup.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/synchronization/mutex.h"
#include "mediapipe/framework/api2/node.h"
#include "mediapipe/framework/api2/packet.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/port/android_trace_section.h"
#include "mediapipe/framework/port/opencv_core_inc.h"
#include "mediapipe/framework/port/opencv_imgproc_inc.h"
#include "mediapipe/framework/port/ret_check.h"
#include "mediapipe/gpu/egl_surface_holder.h"
#include "mediapipe/gpu/gl_base.h"
#include "mediapipe/gpu/gl_calculator_helper.h"
#include "mediapipe/gpu/gpu_buffer.h"
#include "mediapipe/gpu/shader_util.h"
#include "mediapipe/util/render_data.pb.h"
#include "tiled_preview_annotations.h"
#include <EGL/eglext.h>

namespace mediapipe {
namespace {

constexpr char kCameraVertex[] = R"(#version 300 es
uniform mat4 camera_transform;
out vec2 camera_uv;
void main() {
  vec2 p = vec2(float(gl_VertexID & 1), float(gl_VertexID >> 1));
  gl_Position = vec4(2.0 * p - 1.0, 0.0, 1.0);
  camera_uv = (camera_transform * vec4(p.x, 1.0 - p.y, 0.0, 1.0)).xy;
}
)";
constexpr char kCameraFragment[] = R"(
precision mediump float;
#ifdef EXTERNAL_CAMERA
uniform samplerExternalOES camera_texture;
#else
uniform sampler2D camera_texture;
#endif
in vec2 camera_uv;
out vec4 color;
void main() {
  color = vec4(texture(camera_texture, camera_uv).rgb, 1.0);
}
)";
constexpr char kOverlayVertex[] = R"(#version 300 es
layout(location=0) in vec2 position;
layout(location=1) in vec2 coverage_uv;
layout(location=2) in vec3 color;
out vec2 atlas_uv;
out vec3 rgb;
void main() {
  gl_Position = vec4(position, 0.0, 1.0);
  atlas_uv = coverage_uv;
  rgb = color;
}
)";
constexpr char kOverlayFragment[] = R"(#version 300 es
precision mediump float;
uniform sampler2D atlas;
in vec2 atlas_uv;
in vec3 rgb;
out vec4 color;
void main() {
  color = vec4(rgb, texture(atlas, atlas_uv).r);
}
)";

constexpr int kFirstGlyph = 32;
constexpr int kLastGlyph = 126;
constexpr int kGlyphWidth = 32;
constexpr int kGlyphHeight = 40;
constexpr int kGlyphBaseline = 28;
constexpr int kAtlasColumns = 16;
constexpr int kAtlasWidth = kGlyphWidth * kAtlasColumns;
constexpr int kAtlasHeight = kGlyphHeight * 6;

struct Vertex {
  float x, y, u, v, r, g, b;
};

struct OverlayMesh {
  api2::Packet<RenderData> annotations;
  std::vector<Vertex> vertices;
  int width = 0;
  int height = 0;
};

constexpr std::array<float, 16> kFramebufferTransform{
    1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1};

absl::StatusOr<bool> FitPreviewWindow(EGLDisplay display, EGLSurface window,
                                      int frame_width, int frame_height) {
  EGLint width = 0;
  EGLint height = 0;
  RET_CHECK(eglQuerySurface(display, window, EGL_WIDTH, &width));
  RET_CHECK(eglQuerySurface(display, window, EGL_HEIGHT, &height));
  if (width <= 0 || height <= 0) return false;
  glBindFramebuffer(GL_FRAMEBUFFER, 0);
  const double scale = std::min(static_cast<double>(width) / frame_width,
                                static_cast<double>(height) / frame_height);
  const int fitted_w = static_cast<int>(std::round(scale * frame_width));
  const int fitted_h = static_cast<int>(std::round(scale * frame_height));
  if (fitted_w != width || fitted_h != height) {
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
  }
  glViewport((width - fitted_w) / 2, (height - fitted_h) / 2, fitted_w, fitted_h);
  return true;
}

template <class Work>
absl::Status UsePreviewWindow(EglSurfaceHolder& surface,
                              uint64_t expected_generation, Work&& work) {
  absl::MutexLock lock(surface.mutex);
  const EGLSurface window = surface.surface;
  if (window == EGL_NO_SURFACE || !surface.rendering_enabled ||
      (expected_generation != 0 && surface.generation != expected_generation)) {
    return absl::OkStatus();
  }

  const EGLDisplay display = eglGetCurrentDisplay();
  const EGLContext context = eglGetCurrentContext();
  const EGLSurface old_draw = eglGetCurrentSurface(EGL_DRAW);
  const EGLSurface old_read = eglGetCurrentSurface(EGL_READ);
  {
    AndroidTraceSection bind("DG preview window bind");
    RET_CHECK(eglMakeCurrent(display, window, window, context));
  }
  auto restore = absl::MakeCleanup([&] {
    AndroidTraceSection unbind("DG preview window restore");
    eglMakeCurrent(display, old_draw, old_read, context);
  });
  return work(display, window);
}

class TiledPreviewSurfaceCalculator : public api2::Node {
 public:
  static constexpr api2::Input<GpuBuffer> kVideo{"PREVIEW"};
  static constexpr api2::SideInput<std::shared_ptr<TiledPreviewAnnotations>>
      kAnnotations{"ANNOTATIONS"};
  static constexpr api2::SideInput<std::unique_ptr<EglSurfaceHolder>> kSurface{
      "SURFACE"};
  static constexpr api2::Output<uint64_t>::Optional kReady{"READY"};
  static constexpr api2::Output<GpuBuffer>::Optional kComposed{"COMPOSED"};
  MEDIAPIPE_NODE_CONTRACT(kVideo, kAnnotations, kSurface, kReady, kComposed);

  static absl::Status UpdateContract(CalculatorContract* cc) {
    RET_CHECK_NE(cc->Outputs().HasTag("READY"), cc->Outputs().HasTag("COMPOSED"));
    return GlCalculatorHelper::UpdateContract(cc);
  }

  absl::Status Open(CalculatorContext* cc) override {
    surface_ = kSurface(cc).Get().get();
    annotations_ = kAnnotations(cc).Get();
    return helper_.Open(cc);
  }

  absl::Status Process(CalculatorContext* cc) override {
    if (kVideo(cc).IsEmpty()) return absl::OkStatus();

    AndroidTraceSection preview("DG direct preview stage");
    const GpuBuffer& frame = *kVideo(cc);
    auto annotations = annotations_->ForFrame(frame.width(), frame.height(),
                                              cc->InputTimestamp());
    uint64_t generation = 0;
    GpuBuffer composed;
    ABSL_RETURN_IF_ERROR(helper_.RunInGlContext([&]() -> absl::Status {
      auto draw = [&]() -> absl::Status {
        {
          const auto source = helper_.CreateSourceTexture(frame);
          const auto* transform = source.texture_transform();
          ABSL_RETURN_IF_ERROR(PrepareCameraProgram(transform != nullptr));
          AndroidTraceSection draw("DG surface draw");
          DrawCamera(source, transform);
        }  // Release the input read view before drawing the annotations.
        ABSL_RETURN_IF_ERROR(PrepareOverlay());
        AndroidTraceSection overlay("DG overlay geometry");
        const size_t previous_cell_count = cells_.vertices.size();
        const bool cells_changed = UpdateMesh(
            cells_, std::move(annotations.cells), frame.width(), frame.height());
        const bool tracks_changed = UpdateMesh(
            tracks_, std::move(annotations.tracks), frame.width(), frame.height());
        DrawOverlay(cells_changed, tracks_changed ||
                                       previous_cell_count != cells_.vertices.size());
        return absl::OkStatus();
      };
      glDisable(GL_DEPTH_TEST);
      glDisable(GL_SCISSOR_TEST);
      glDisable(GL_BLEND);
      if (kComposed(cc).IsConnected()) {
        AndroidTraceSection trace("DG AVC compose");
        auto destination = helper_.CreateDestinationTexture(frame.width(), frame.height());
        helper_.BindFramebuffer(destination);
        ABSL_RETURN_IF_ERROR(draw());
        composed = std::move(*destination.GetFrame<GpuBuffer>());
        return absl::OkStatus();
      }
      return UsePreviewWindow(*surface_, 0, [&](EGLDisplay display, EGLSurface window)
                                               -> absl::Status {
        ABSL_ASSIGN_OR_RETURN(bool drawable, FitPreviewWindow(display, window, frame.width(), frame.height()));
        if (!drawable) return absl::OkStatus();
        ABSL_RETURN_IF_ERROR(draw());
        generation = surface_->generation;
        return absl::OkStatus();
      });
    }));
    if (composed) {
      kComposed(cc).Send(std::move(composed));
    } else {
      kReady(cc).Send(generation);
    }
    return absl::OkStatus();
  }

  absl::Status Close(CalculatorContext* cc) override {
    return helper_.RunInGlContext([this] {
      glDeleteProgram(camera_2d_);
      glDeleteProgram(camera_external_);
      glDeleteProgram(overlay_);
      glDeleteBuffers(1, &vertex_buffer_);
      glDeleteVertexArrays(1, &vertex_array_);
      glDeleteTextures(1, &atlas_);
      return absl::OkStatus();
    });
  }

 private:
  absl::Status PrepareCameraProgram(bool external) {
    GLuint& program = external ? camera_external_ : camera_2d_;
    if (program != 0) return absl::OkStatus();
    const std::string shader = absl::StrCat(
        "#version 300 es\n",
        external ? "#extension GL_OES_EGL_image_external_essl3 : require\n"
                   "#define EXTERNAL_CAMERA\n"
                 : "",
        kCameraFragment);
    GlhCreateProgram(kCameraVertex, shader.c_str(), 0, nullptr, nullptr, &program);
    RET_CHECK(program != 0) << "Could not compile preview camera shaders";
    GLint& uniform = external ? camera_external_matrix_ : camera_2d_matrix_;
    uniform = glGetUniformLocation(program, "camera_transform");
    glUseProgram(program);
    glUniform1i(glGetUniformLocation(program, "camera_texture"), 0);
    return absl::OkStatus();
  }

  absl::Status PrepareOverlay() {
    if (overlay_ != 0) return absl::OkStatus();
    GlhCreateProgram(kOverlayVertex, kOverlayFragment, 0, nullptr, nullptr, &overlay_);
    RET_CHECK(overlay_ != 0) << "Could not compile preview overlay shaders";

    cv::Mat coverage(kAtlasHeight, kAtlasWidth, CV_8UC1, cv::Scalar(0));
    int baseline;
    glyph_cap_height_ =
        cv::getTextSize("H", cv::FONT_HERSHEY_SIMPLEX, 1.0, 1, &baseline).height;
    for (int ch = kFirstGlyph; ch <= kLastGlyph; ++ch) {
      const int slot = ch - kFirstGlyph;
      const int x = slot % kAtlasColumns * kGlyphWidth;
      const int y = slot / kAtlasColumns * kGlyphHeight;
      const std::string glyph(1, static_cast<char>(ch));
      glyph_widths_[slot] =
          cv::getTextSize(glyph, cv::FONT_HERSHEY_SIMPLEX, 1.0, 1, &baseline).width;
      cv::putText(coverage, glyph, cv::Point(x + 1, y + kGlyphBaseline),
                  cv::FONT_HERSHEY_SIMPLEX, 1.0, cv::Scalar(255), 1, cv::LINE_AA);
    }
    coverage.at<uint8_t>(kAtlasHeight - 1, kAtlasWidth - 1) = 255;

    glGenTextures(1, &atlas_);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, atlas_);
    {
      AndroidTraceSection upload("DG glyph atlas initialization");
      glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, kAtlasWidth, kAtlasHeight, 0,
                   GL_RED, GL_UNSIGNED_BYTE, coverage.data);
    }
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glBindTexture(GL_TEXTURE_2D, 0);

    glGenVertexArrays(1, &vertex_array_);
    glGenBuffers(1, &vertex_buffer_);
    glBindVertexArray(vertex_array_);
    glBindBuffer(GL_ARRAY_BUFFER, vertex_buffer_);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, sizeof(Vertex),
                          reinterpret_cast<const void*>(offsetof(Vertex, x)));
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, sizeof(Vertex),
                          reinterpret_cast<const void*>(offsetof(Vertex, u)));
    glVertexAttribPointer(2, 3, GL_FLOAT, GL_FALSE, sizeof(Vertex),
                          reinterpret_cast<const void*>(offsetof(Vertex, r)));
    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    glEnableVertexAttribArray(2);
    glBindVertexArray(0);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    return absl::OkStatus();
  }

  void DrawCamera(const GlTexture& source, const std::array<float, 16>* transform) {
    constexpr std::array<float, 16> identity{
        1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
    glUseProgram(transform ? camera_external_ : camera_2d_);
    glUniformMatrix4fv(transform ? camera_external_matrix_ : camera_2d_matrix_,
                       1, GL_FALSE, transform ? transform->data() : identity.data());
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(source.target(), source.name());
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glBindTexture(source.target(), 0);
  }

  void AddQuad(std::vector<Vertex>& vertices, float left, float top, float right,
               float bottom, float u0, float v0, float u1, float v1,
               const std::array<float, 3>& color, int width, int height) {
    if (!(right > left && bottom > top)) return;
    const float x0 = 2.0f * left / width - 1.0f;
    const float x1 = 2.0f * right / width - 1.0f;
    const float y0 = 1.0f - 2.0f * top / height;
    const float y1 = 1.0f - 2.0f * bottom / height;
    const auto [r, g, b] = color;
    const Vertex tl{x0, y0, u0, v0, r, g, b};
    const Vertex tr{x1, y0, u1, v0, r, g, b};
    const Vertex bl{x0, y1, u0, v1, r, g, b};
    const Vertex br{x1, y1, u1, v1, r, g, b};
    vertices.insert(vertices.end(), {tl, bl, tr, tr, bl, br});
  }

  void AppendAnnotations(const RenderData& data, int width, int height,
                         std::vector<Vertex>& vertices) {
    for (const RenderAnnotation& annotation : data.render_annotations()) {
      const auto& rgb = annotation.color();
      const std::array<float, 3> color{rgb.r() / 255.0f, rgb.g() / 255.0f,
                                        rgb.b() / 255.0f};
      if (annotation.has_rectangle()) {
        const auto& rect = annotation.rectangle();
        const float x_scale = rect.normalized() ? width : 1;
        const float y_scale = rect.normalized() ? height : 1;
        const float left = rect.left() * x_scale;
        const float right = rect.right() * x_scale;
        const float top = rect.top() * y_scale;
        const float bottom = rect.bottom() * y_scale;
        const float stroke = std::max(1.0f, static_cast<float>(annotation.thickness()));
        constexpr float u = (kAtlasWidth - 0.5f) / kAtlasWidth;
        constexpr float v = (kAtlasHeight - 0.5f) / kAtlasHeight;
        AddQuad(vertices, left, top, right, top + stroke, u, v, u, v, color,
                width, height);
        AddQuad(vertices, left, bottom - stroke, right, bottom, u, v, u, v,
                color, width, height);
        AddQuad(vertices, left, top + stroke, left + stroke, bottom - stroke,
                u, v, u, v, color, width, height);
        AddQuad(vertices, right - stroke, top + stroke, right, bottom - stroke,
                u, v, u, v, color, width, height);
      } else if (annotation.has_text()) {
        const auto& text = annotation.text();
        float x = text.left() * (text.normalized() ? width : 1);
        const float baseline = text.baseline() * (text.normalized() ? height : 1);
        const float scale = text.font_height() * (text.normalized() ? height : 1) /
                            glyph_cap_height_;
        for (const unsigned char ch : text.display_text()) {
          const int slot = (ch >= kFirstGlyph && ch <= kLastGlyph ? ch : '?') -
                           kFirstGlyph;
          const int gx = slot % kAtlasColumns * kGlyphWidth;
          const int gy = slot / kAtlasColumns * kGlyphHeight;
          const float left = x - scale;
          const float top = baseline - scale * kGlyphBaseline;
          AddQuad(vertices, left, top, left + scale * kGlyphWidth,
                  top + scale * kGlyphHeight, (gx + 0.5f) / kAtlasWidth,
                  (gy + 0.5f) / kAtlasHeight,
                  (gx + kGlyphWidth - 0.5f) / kAtlasWidth,
                  (gy + kGlyphHeight - 0.5f) / kAtlasHeight, color, width, height);
          x += scale * glyph_widths_[slot];
        }
      }
    }
  }

  bool UpdateMesh(OverlayMesh& mesh, api2::Packet<RenderData> annotations,
                  int width, int height) {
    if (annotations.IsEmpty() || annotations->render_annotations().empty()) {
      const bool changed = !mesh.vertices.empty();
      mesh.vertices.clear();
      mesh.annotations = {};
      return changed;
    }
    if (mesh.width == width && mesh.height == height &&
        !mesh.annotations.IsEmpty() && &*mesh.annotations == &*annotations) {
      return false;
    }
    mesh.width = width;
    mesh.height = height;
    mesh.vertices.clear();
    AppendAnnotations(*annotations, width, height, mesh.vertices);
    mesh.annotations = std::move(annotations);
    return true;
  }

  void DrawOverlay(bool cells_changed, bool tracks_changed) {
    // Keep the grid as a prefix of the VBO so both layers use one draw call.
    // Track updates replace just the suffix while the grid stays resident.
    const size_t cell_bytes = cells_.vertices.size() * sizeof(Vertex);
    const size_t track_bytes = tracks_.vertices.size() * sizeof(Vertex);
    const size_t bytes = cell_bytes + track_bytes;
    if (bytes == 0) return;
    const bool grow_buffer = bytes > vertex_buffer_bytes_;
    if (grow_buffer || cells_changed || tracks_changed) {
      glBindBuffer(GL_ARRAY_BUFFER, vertex_buffer_);
      if (grow_buffer) {
        vertex_buffer_bytes_ = std::max(bytes, vertex_buffer_bytes_ * 2);
        glBufferData(GL_ARRAY_BUFFER, vertex_buffer_bytes_, nullptr,
                     GL_DYNAMIC_DRAW);
      }
      if ((grow_buffer || cells_changed) && cell_bytes != 0) {
        glBufferSubData(GL_ARRAY_BUFFER, 0, cell_bytes, cells_.vertices.data());
      }
      if ((grow_buffer || tracks_changed) && track_bytes != 0) {
        glBufferSubData(GL_ARRAY_BUFFER, cell_bytes, track_bytes, tracks_.vertices.data());
      }
      glBindBuffer(GL_ARRAY_BUFFER, 0);
    }
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glUseProgram(overlay_);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, atlas_);
    glBindVertexArray(vertex_array_);
    glDrawArrays(GL_TRIANGLES, 0, bytes / sizeof(Vertex));
    glBindVertexArray(0);
    glBindTexture(GL_TEXTURE_2D, 0);
    glDisable(GL_BLEND);
  }

  GlCalculatorHelper helper_;
  std::shared_ptr<TiledPreviewAnnotations> annotations_;
  EglSurfaceHolder* surface_ = nullptr;
  GLuint camera_2d_ = 0;
  GLuint camera_external_ = 0;
  GLint camera_2d_matrix_ = -1;
  GLint camera_external_matrix_ = -1;
  GLuint overlay_ = 0;
  GLuint atlas_ = 0;
  GLuint vertex_array_ = 0;
  GLuint vertex_buffer_ = 0;
  size_t vertex_buffer_bytes_ = 0;
  OverlayMesh cells_;
  OverlayMesh tracks_;
  int glyph_cap_height_ = 0;
  std::array<int, kLastGlyph - kFirstGlyph + 1> glyph_widths_{};
};

MEDIAPIPE_REGISTER_NODE(TiledPreviewSurfaceCalculator);

// The direct path swaps on the draw context. During WebRTC the display uses a
// separate context and a bounded queue of composed textures.
class TiledPreviewPresentCalculator : public api2::Node {
 public:
  static constexpr api2::Input<uint64_t>::Optional kReady{"READY"};
  static constexpr api2::Input<GpuBuffer>::Optional kComposed{"COMPOSED"};
  static constexpr api2::SideInput<std::unique_ptr<EglSurfaceHolder>> kSurface{
      "SURFACE"};
  static constexpr api2::Output<bool> kPresented{"PRESENTED"};
  static constexpr api2::Output<bool> kFirstFrame{"FIRST_PREVIEW"};
  MEDIAPIPE_NODE_CONTRACT(kReady, kComposed, kSurface, kPresented, kFirstFrame);

  static absl::Status UpdateContract(CalculatorContract* cc) {
    RET_CHECK_NE(cc->Inputs().HasTag("READY"), cc->Inputs().HasTag("COMPOSED"));
    return GlCalculatorHelper::UpdateContract(cc);
  }

  absl::Status Open(CalculatorContext* cc) override {
    surface_ = kSurface(cc).Get().get();
    return helper_.Open(cc);
  }

  absl::Status Process(CalculatorContext* cc) override {
    const bool composed = kComposed(cc).IsConnected();
    const uint64_t generation = composed ? 0 : *kReady(cc);
    bool presented = false;
    if (composed || generation != 0) {
      ABSL_RETURN_IF_ERROR(helper_.RunInGlContext([&] {
        return UsePreviewWindow(
            *surface_, generation, [&](EGLDisplay display, EGLSurface window)
                                       -> absl::Status {
              if (composed) {
                const auto& frame = *kComposed(cc);
                glDisable(GL_DEPTH_TEST);
                glDisable(GL_SCISSOR_TEST);
                glDisable(GL_BLEND);
                ABSL_ASSIGN_OR_RETURN(bool drawable,
                    FitPreviewWindow(display, window, frame.width(), frame.height()));
                if (!drawable) return absl::OkStatus();
                ABSL_RETURN_IF_ERROR(DrawComposed(frame));
              }
#ifdef EGL_ANDROID_presentation_time
              if (surface_->update_presentation_time) {
                static const auto set_presentation_time =
                    reinterpret_cast<PFNEGLPRESENTATIONTIMEANDROIDPROC>(
                        eglGetProcAddress("eglPresentationTimeANDROID"));
                RET_CHECK(set_presentation_time &&
                          set_presentation_time(
                              display, window,
                              cc->InputTimestamp().Microseconds() * 1000));
              }
#endif
              AndroidTraceSection swap(
                  AndroidTraceSection::Enabled()
                      ? absl::StrCat("DG surface swap ", cc->InputTimestamp().Value()).c_str()
                      : nullptr);
              presented = eglSwapBuffers(display, window);
              RET_CHECK(presented || !surface_->rendering_enabled);
              return absl::OkStatus();
            });
      }));
    }
    kPresented(cc).Send(presented);
    if (presented && !first_frame_sent_) {
      first_frame_sent_ = true;
      kFirstFrame(cc).Send(true);
    }
    return absl::OkStatus();
  }

  absl::Status Close(CalculatorContext*) override {
    if (program_ == 0) return absl::OkStatus();
    return helper_.RunInGlContext([this] {
      glDeleteProgram(program_);
      return absl::OkStatus();
    });
  }

 private:
  absl::Status DrawComposed(const GpuBuffer& frame) {
    AndroidTraceSection trace("DG AVC display draw");
    if (program_ == 0) {
      const std::string fragment = absl::StrCat("#version 300 es\n", kCameraFragment);
      GlhCreateProgram(kCameraVertex, fragment.c_str(), 0, nullptr, nullptr, &program_);
      RET_CHECK(program_ != 0) << "Could not compile the composed preview shader";
      glUseProgram(program_);
      glUniform1i(glGetUniformLocation(program_, "camera_texture"), 0);
      glUniformMatrix4fv(glGetUniformLocation(program_, "camera_transform"), 1, GL_FALSE,
                         kFramebufferTransform.data());
    } else {
      glUseProgram(program_);
    }
    const auto source = helper_.CreateSourceTexture(frame);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(source.target(), source.name());
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glBindTexture(source.target(), 0);
    return absl::OkStatus();
  }

  GlCalculatorHelper helper_;
  EglSurfaceHolder* surface_ = nullptr;
  GLuint program_ = 0;
  bool first_frame_sent_ = false;
};

MEDIAPIPE_REGISTER_NODE(TiledPreviewPresentCalculator);

}  // namespace
}  // namespace mediapipe
