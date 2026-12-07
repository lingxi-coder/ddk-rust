// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.mediapipe;

import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.opengl.EGL14;
import android.opengl.EGLExt;
import android.opengl.GLES20;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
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

/** Binds a composed MediaPipe GpuBuffer stream to an Android AVC input Surface. */
public final class MediaPipeAvcEncoder implements AutoCloseable {
  public interface EncodedOutput {
    /** Return true to request a new keyframe after the sender dropped compressed data. */
    boolean packet(ByteBuffer buffer, int offset, int size, long ptsUs, boolean codecConfig);
  }

  private static final int EGL_RECORDABLE_ANDROID = 0x3142;
  private static final int FPS = 30;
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
    HandlerThread callbacks = new HandlerThread("DG encoder drain");
    MediaCodec codec = null;
    Surface input = null;
    try {
      callbacks.start();
      MediaFormat format = format(MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline);
      MediaCodecList encoders = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
      String name = encoders.findEncoderForFormat(format);
      if (name == null) {
        format = format(MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
        name = encoders.findEncoderForFormat(format);
      }
      if (name == null) {
        throw new IllegalStateException("No AVC Surface encoder for " + width + "×" + height);
      }
      codec = MediaCodec.createByCodecName(name);
      codec.setCallback(new OutputCallback(), new Handler(callbacks.getLooper()));
      codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
      input = codec.createInputSurface();
      codec.start();
      render(input);
    } catch (IOException | RuntimeException | LinkageError failure) {
      fail(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    } finally {
      close();
      callbacks.quitSafely();
      try {
        callbacks.join();
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      try {
        if (codec != null) {
          codec.release();
        }
      } finally {
        if (input != null) {
          input.release();
        }
      }
    }
  }

  private MediaFormat format(int profile) {
    MediaFormat format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
    format.setInteger(MediaFormat.KEY_COLOR_FORMAT,
        MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
    format.setInteger(MediaFormat.KEY_BIT_RATE, 2_800_000);
    format.setInteger(MediaFormat.KEY_FRAME_RATE, FPS);
    format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1);
    format.setInteger(MediaFormat.KEY_PROFILE, profile);
    format.setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel31);
    return format;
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

  private final class OutputCallback extends MediaCodec.Callback {
    private long lastKeyframeRequestMs = -1000;

    @Override public void onInputBufferAvailable(MediaCodec codec, int index) {}

    @Override public void onOutputFormatChanged(MediaCodec codec, MediaFormat format) {
      for (String key : new String[] {"csd-0", "csd-1"}) {
        ByteBuffer config = format.getByteBuffer(key);
        if (!closed && config != null) {
          send(config, config.position(), config.remaining(), 0, true);
        }
      }
    }

    @Override public void onOutputBufferAvailable(MediaCodec codec, int index, MediaCodec.BufferInfo info) {
      try {
        if (!closed && info.size > 0) {
          ByteBuffer buffer = codec.getOutputBuffer(index);
          boolean config = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0;
          if (buffer != null && send(buffer, info.offset, info.size, info.presentationTimeUs, config)) {
            long now = SystemClock.elapsedRealtime();
            if (now - lastKeyframeRequestMs >= 500) {
              Bundle params = new Bundle();
              params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
              codec.setParameters(params);
              lastKeyframeRequestMs = now;
            }
          }
        }
      } catch (RuntimeException | LinkageError failure) {
        fail(failure);
      } finally {
        try {
          codec.releaseOutputBuffer(index, false);
        } catch (IllegalStateException failure) {
          fail(failure);
        }
      }
    }

    @Override public void onError(MediaCodec codec, MediaCodec.CodecException error) {
      fail(error);
    }

    private boolean send(ByteBuffer buffer, int offset, int size, long timestampUs, boolean config) {
      if (!buffer.isDirect()) {
        ByteBuffer slice = buffer.duplicate();
        slice.position(offset).limit(offset + size);
        buffer = ByteBuffer.allocateDirect(size).put(slice);
        offset = 0;
      }
      return output.packet(buffer, offset, size, timestampUs, config);
    }
  }

  private void fail(Throwable error) {
    if (!closed) {
      close();
      onFailure.accept(error);
    }
  }

  @Override public void close() {
    GraphTextureFrame dropped;
    synchronized (lock) {
      closed = true;
      dropped = pending;
      pending = null;
      lock.notifyAll();
    }
    if (dropped != null) {
      dropped.release();
    }
  }

  public boolean isRunning() {
    return worker.isAlive();
  }

  public void awaitClosed() {
    try {
      worker.join(2000);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }
}
