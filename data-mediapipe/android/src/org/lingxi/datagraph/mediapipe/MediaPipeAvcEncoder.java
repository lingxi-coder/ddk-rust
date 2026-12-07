// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.mediapipe;

import android.media.MediaCodecInfo;
import android.opengl.EGL14;
import android.opengl.EGLExt;
import android.opengl.GLES20;
import android.view.Surface;
import com.google.mediapipe.framework.GraphTextureFrame;
import com.google.mediapipe.framework.Packet;
import com.google.mediapipe.framework.PacketGetter;
import com.google.mediapipe.glutil.EglManager;
import com.google.mediapipe.glutil.TextureRenderer;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.function.Consumer;
import javax.microedition.khronos.egl.EGL10;
import javax.microedition.khronos.egl.EGLSurface;
import org.lingxi.datagraph.codec.AvcSurfaceEncoder;

/** Binds a composed MediaPipe GpuBuffer stream to an Android AVC input Surface. */
public final class MediaPipeAvcEncoder implements AutoCloseable {
  @FunctionalInterface
  public interface EncodedOutput {
    /** Return true to request a new keyframe after the sender dropped compressed data. */
    boolean packet(ByteBuffer buffer, int offset, int size, long ptsUs, boolean codecConfig);
  }

  private static final int EGL_RECORDABLE_ANDROID = 0x3142;
  private static final int FPS = 30;
  private static final int BIT_RATE = 2_800_000;
  private final Object lock = new Object();
  private final Object sharedContext;
  private final int width;
  private final int height;
  private final EncodedOutput output;
  private final Consumer<Throwable> onFailure;
  private final Thread worker;
  private GraphTextureFrame pending;
  private volatile boolean closed;
  private boolean accepting;

  public MediaPipeAvcEncoder(Object sharedContext, boolean portrait,
      EncodedOutput output, Consumer<Throwable> onFailure) {
    this.sharedContext = sharedContext;
    this.width = portrait ? 720 : 1280;
    this.height = portrait ? 1280 : 720;
    this.output = output;
    this.onFailure = onFailure;
    worker = new Thread(this::run, "DG encoder EGL");
    worker.start();
  }

  public void offer(Packet packet) {
    GraphTextureFrame displaced;
    synchronized (lock) {
      if (closed || !accepting) {
        return;
      }
      // The lease survives the packet callback and waits on the producer on the GL thread.
      GraphTextureFrame frame = PacketGetter.getTextureFrameDeferredSync(packet);
      displaced = pending;
      pending = frame;
      lock.notifyAll();
    }
    if (displaced != null) {
      displaced.release();
    }
  }

  private GraphTextureFrame take() throws InterruptedException {
    synchronized (lock) {
      while (!closed && pending == null) {
        lock.wait();
      }
      GraphTextureFrame frame = pending;
      pending = null;
      return frame;
    }
  }

  private void run() {
    if (closed) return;
    try (AvcSurfaceEncoder encoder = AvcSurfaceEncoder.start(width, height, FPS, BIT_RATE,
        MediaCodecInfo.CodecProfileLevel.AVCLevel31,
        (buffer, offset, size, ptsUs, config) ->
            !closed && output.packet(buffer, offset, size, ptsUs, config), this::fail)) {
      render(encoder.inputSurface());
    } catch (IOException | RuntimeException | LinkageError failure) {
      fail(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    } finally {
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
        TextureRenderer renderer = new TextureRenderer();
        renderer.setup();
        renderer.setFlipY(true);
        try {
          GLES20.glClearColor(0f, 0f, 0f, 1f);
          synchronized (lock) {
            accepting = true;
          }
          long lastTimestamp = -1;
          GraphTextureFrame next;
          while ((next = take()) != null) {
            long timestamp = next.getTimestamp();
            try {
              if (lastTimestamp >= 0 && timestamp - lastTimestamp < 30_000) {
                continue;
              }
              double scale = Math.min((double) width / next.getWidth(),
                  (double) height / next.getHeight());
              int drawWidth = Math.max(1, (int) Math.round(next.getWidth() * scale));
              int drawHeight = Math.max(1, (int) Math.round(next.getHeight() * scale));
              GLES20.glViewport((width - drawWidth) / 2, (height - drawHeight) / 2,
                  drawWidth, drawHeight);
              renderer.render(next.getTextureName());
            } finally {
              // Insert the consumer fence before swapping the codec Surface.
              next.release();
            }
            if (!EGLExt.eglPresentationTimeANDROID(EGL14.eglGetCurrentDisplay(),
                EGL14.eglGetCurrentSurface(EGL14.EGL_DRAW), timestamp * 1_000L)
                || !egl.getEgl().eglSwapBuffers(egl.getEglDisplay(), window)) {
              throw new IllegalStateException("Couldn't submit the encoded video Surface frame");
            }
            lastTimestamp = timestamp;
          }
        } finally {
          renderer.release();
        }
      } finally {
        egl.makeNothingCurrent();
        egl.releaseSurface(window);
      }
    } finally {
      egl.release();
    }
  }

  private void fail(Throwable error) {
    if (stopAccepting()) {
      onFailure.accept(error);
    }
  }

  @Override public void close() {
    stopAccepting();
  }

  private boolean stopAccepting() {
    GraphTextureFrame dropped;
    synchronized (lock) {
      if (closed) return false;
      closed = true;
      dropped = pending;
      pending = null;
      lock.notifyAll();
    }
    if (dropped != null) {
      dropped.release();
    }
    return true;
  }

  public boolean isRunning() {
    return worker.isAlive();
  }

  public void awaitClosed() {
    if (Thread.currentThread() == worker) return;
    boolean interrupted = false;
    // The owner releases the shared EGL context after the renderer returns its leases.
    while (worker.isAlive()) {
      try {
        worker.join();
      } catch (InterruptedException interruption) {
        interrupted = true;
      }
    }
    if (interrupted) Thread.currentThread().interrupt();
  }
}
