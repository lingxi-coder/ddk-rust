// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.mediapipe;

import android.media.MediaCodecInfo;
import android.opengl.EGL14;
import android.opengl.EGLExt;
import android.opengl.GLES11Ext;
import android.opengl.GLES20;
import android.os.Build;
import android.os.Trace;
import android.view.Surface;
import com.google.mediapipe.framework.GraphTextureFrame;
import com.google.mediapipe.framework.Packet;
import com.google.mediapipe.framework.PacketGetter;
import com.google.mediapipe.glutil.CommonShaders;
import com.google.mediapipe.glutil.EglManager;
import com.google.mediapipe.glutil.ShaderUtil;
import com.google.mediapipe.glutil.TextureRenderer;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.FloatBuffer;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import javax.microedition.khronos.egl.EGL10;
import javax.microedition.khronos.egl.EGLSurface;
import org.lingxi.datagraph.codec.AvcSurfaceEncoder;

/** Renders retained GPU frames into an AVC encoder Surface. */
public final class MediaPipeAvcEncoder implements AutoCloseable {
  @FunctionalInterface
  public interface EncodedOutput {
    boolean packet(ByteBuffer buffer, int offset, int size, long ptsUs, boolean codecConfig);
  }

  private static final int EGL_RECORDABLE_ANDROID = 0x3142;
  private final Object lock = new Object();
  private final Object sharedContext;
  private final int width;
  private final int height;
  private final int fps;
  private final int bitRate;
  private final int keyframeInterval;
  private final boolean requireHardware;
  private final boolean flipY;
  private final EncodedOutput output;
  private final LongConsumer discarded;
  private final Consumer<Throwable> onFailure;
  private final Thread worker;
  private Frame pending;
  private volatile AvcSurfaceEncoder encoder;
  private volatile State state = State.ACCEPTING;

  private enum State {
    ACCEPTING, DRAINING, CLOSED
  }

  private static final class Frame {
    final GraphTextureFrame texture;
    final float[] transform;

    Frame(GraphTextureFrame texture, float[] transform) {
      this.texture = texture;
      this.transform = transform;
    }
  }

  public MediaPipeAvcEncoder(Object sharedContext, boolean portrait,
      EncodedOutput output, Consumer<Throwable> onFailure) {
    this(sharedContext, portrait ? 720 : 1280, portrait ? 1280 : 720,
        30, 2_800_000, 1, false, true, output, pts -> {}, onFailure);
  }

  MediaPipeAvcEncoder(Object sharedContext, int width, int height, int fps, int bitRate,
      int keyframeInterval, boolean requireHardware, boolean flipY, EncodedOutput output,
      LongConsumer discarded, Consumer<Throwable> onFailure) {
    this.sharedContext = sharedContext;
    this.width = width;
    this.height = height;
    this.fps = fps;
    this.bitRate = bitRate;
    this.keyframeInterval = keyframeInterval;
    this.requireHardware = requireHardware;
    this.flipY = flipY;
    this.output = output;
    this.discarded = discarded;
    this.onFailure = onFailure;
    worker = new Thread(this::run, "DG encoder EGL");
    worker.start();
  }

  public void offer(Packet packet) {
    offer(PacketGetter.getTextureFrameDeferredSync(packet), null);
  }

  void offer(GraphTextureFrame texture, float[] transform) {
    Frame offered = new Frame(texture, transform);
    Frame displaced;
    synchronized (lock) {
      if (state != State.ACCEPTING) {
        displaced = offered;
      } else {
        displaced = pending;
        pending = offered;
        lock.notifyAll();
      }
    }
    discard(displaced);
  }

  private void discard(Frame frame) {
    if (frame == null) return;
    long timestamp = frame.texture.getTimestamp();
    boolean tracing = Build.VERSION.SDK_INT < 29 || Trace.isEnabled();
    if (tracing) Trace.beginSection("DG AVC encoder displaced " + timestamp);
    try {
      frame.texture.release();
    } finally {
      if (tracing) Trace.endSection();
    }
    discarded.accept(timestamp);
  }

  private Frame take() throws InterruptedException {
    synchronized (lock) {
      while (state == State.ACCEPTING && pending == null) lock.wait();
      Frame next = pending;
      pending = null;
      return next;
    }
  }

  private void run() {
    if (state == State.CLOSED) return;
    try (AvcSurfaceEncoder codec = AvcSurfaceEncoder.start(width, height, fps, bitRate,
        MediaCodecInfo.CodecProfileLevel.AVCLevel31, keyframeInterval, requireHardware,
        (buffer, offset, size, ptsUs, config) ->
            state != State.CLOSED && output.packet(buffer, offset, size, ptsUs, config), this::fail)) {
      encoder = codec;
      render(codec.inputSurface());
      if (state == State.DRAINING) codec.finish();
    } catch (IOException | RuntimeException | LinkageError failure) {
      fail(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    } finally {
      encoder = null;
      close();
    }
  }

  private void render(Surface input) throws InterruptedException {
    int[] attributes = {EGL_RECORDABLE_ANDROID, 1, EGL10.EGL_DEPTH_SIZE, 0,
        EGL10.EGL_ALPHA_SIZE, 0, EGL10.EGL_NONE};
    EglManager egl = new EglManager(sharedContext, attributes);
    try {
      EGLSurface window = egl.createWindowSurface(input);
      try {
        egl.makeCurrent(window, window);
        TextureRenderer regular = new TextureRenderer();
        regular.setup();
        regular.setFlipY(flipY);
        ExternalInputRenderer external = new ExternalInputRenderer();
        try {
          GLES20.glClearColor(0f, 0f, 0f, 1f);
          long lastTimestamp = Long.MIN_VALUE;
          Frame frame;
          while ((frame = take()) != null) {
            GraphTextureFrame texture = frame.texture;
            long timestamp = texture.getTimestamp();
            try {
              if (lastTimestamp != Long.MIN_VALUE && timestamp - lastTimestamp < 900_000L / fps) {
                boolean tracing = Build.VERSION.SDK_INT < 29 || Trace.isEnabled();
                if (tracing) Trace.beginSection("DG AVC encoder rate limited " + timestamp);
                try {
                  discarded.accept(timestamp);
                } finally {
                  if (tracing) Trace.endSection();
                }
                continue;
              }
              draw(frame, regular, external, timestamp);
            } finally {
              // Publish the texture read fence before any wait on the encoder window.
              texture.release();
            }
            Trace.beginSection("DG AVC encode Surface " + timestamp);
            try {
              if (!EGLExt.eglPresentationTimeANDROID(EGL14.eglGetCurrentDisplay(),
                  EGL14.eglGetCurrentSurface(EGL14.EGL_DRAW), timestamp * 1_000L)
                  || !egl.getEgl().eglSwapBuffers(egl.getEglDisplay(), window)) {
                throw new IllegalStateException("Couldn't submit the encoded video Surface frame");
              }
            } finally {
              Trace.endSection();
            }
            lastTimestamp = timestamp;
          }
        } finally {
          regular.release();
          external.close();
        }
      } finally {
        egl.makeNothingCurrent();
        egl.releaseSurface(window);
      }
    } finally {
      egl.release();
    }
  }

  private void draw(Frame frame, TextureRenderer regular, ExternalInputRenderer external,
      long timestamp) {
    Trace.beginSection("DG AVC encode draw " + timestamp);
    try {
      GraphTextureFrame texture = frame.texture;
      double scale = Math.min((double) width / texture.getWidth(),
          (double) height / texture.getHeight());
      int drawWidth = Math.max(1, (int) Math.round(texture.getWidth() * scale));
      int drawHeight = Math.max(1, (int) Math.round(texture.getHeight() * scale));
      if (drawWidth != width || drawHeight != height) {
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT);
      }
      GLES20.glViewport((width - drawWidth) / 2, (height - drawHeight) / 2, drawWidth, drawHeight);
      if (frame.transform == null) regular.render(texture.getTextureName());
      else external.render(texture.getTextureName(), frame.transform);
    } finally {
      Trace.endSection();
    }
  }

  private void fail(Throwable error) {
    close();
    onFailure.accept(error);
  }

  void requestKeyframe() {
    AvcSurfaceEncoder codec = encoder;
    if (codec != null) codec.requestKeyframe();
  }

  void finish() {
    stop(State.DRAINING);
  }

  @Override public void close() {
    stop(State.CLOSED);
  }

  private void stop(State nextState) {
    Frame released = null;
    synchronized (lock) {
      if (state == State.CLOSED) return;
      state = nextState;
      if (nextState == State.CLOSED) {
        released = pending;
        pending = null;
      }
      lock.notifyAll();
    }
    discard(released);
  }

  public boolean isRunning() {
    return worker.isAlive();
  }

  public void awaitClosed() {
    if (Thread.currentThread() == worker) return;
    boolean interrupted = false;
    while (worker.isAlive()) {
      try {
        worker.join();
      } catch (InterruptedException interruption) {
        interrupted = true;
      }
    }
    if (interrupted) Thread.currentThread().interrupt();
  }

  private static final class ExternalInputRenderer {
    private final FloatBuffer uv = ShaderUtil.floatBuffer(0f, 1f, 1f, 1f, 0f, 0f, 1f, 0f);
    private int program;
    private int matrix;

    void render(int name, float[] transform) {
      if (program == 0) {
        Map<String, Integer> attributes = new HashMap<>();
        attributes.put("position", 1);
        attributes.put("texture_coordinate", 2);
        program = ShaderUtil.createProgram(
            CommonShaders.VERTEX_SHADER, CommonShaders.FRAGMENT_SHADER_EXTERNAL, attributes);
        if (program == 0) throw new IllegalStateException("Could not render an AVC OES input");
        GLES20.glUseProgram(program);
        matrix = GLES20.glGetUniformLocation(program, "texture_transform");
        GLES20.glUniform1i(GLES20.glGetUniformLocation(program, "video_frame"), 0);
      }
      GLES20.glUseProgram(program);
      GLES20.glActiveTexture(GLES20.GL_TEXTURE0);
      GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, name);
      GLES20.glUniformMatrix4fv(matrix, 1, false, transform, 0);
      GLES20.glEnableVertexAttribArray(1);
      GLES20.glEnableVertexAttribArray(2);
      GLES20.glVertexAttribPointer(1, 2, GLES20.GL_FLOAT, false, 0,
          CommonShaders.SQUARE_VERTICES.duplicate());
      GLES20.glVertexAttribPointer(2, 2, GLES20.GL_FLOAT, false, 0, uv);
      GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4);
      GLES20.glDisableVertexAttribArray(1);
      GLES20.glDisableVertexAttribArray(2);
      GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, 0);
    }

    void close() {
      GLES20.glDeleteProgram(program);
    }
  }
}
