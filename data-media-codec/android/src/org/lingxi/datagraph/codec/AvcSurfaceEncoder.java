// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.codec;

import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Log;
import android.view.Surface;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** Android AVC encoder with a Surface input and borrowed compressed output buffers. */
public final class AvcSurfaceEncoder implements AutoCloseable {
  @FunctionalInterface
  public interface EncodedOutput {
    /** Consume the direct buffer before returning. Return true to request a keyframe. */
    boolean packet(ByteBuffer buffer, int offset, int size, long ptsUs, boolean codecConfig);
  }

  private final MediaCodec codec;
  private final Surface input;
  private final HandlerThread callbackThread;
  private final Drain drain;
  private final AtomicBoolean closed = new AtomicBoolean();

  private AvcSurfaceEncoder(MediaCodec codec, Surface input, HandlerThread callbackThread,
      Drain drain) {
    this.codec = codec;
    this.input = input;
    this.callbackThread = callbackThread;
    this.drain = drain;
  }

  public static AvcSurfaceEncoder start(int width, int height, int fps, int bitRate, int level,
      EncodedOutput output, Consumer<Throwable> onFailure) throws IOException {
    return start(width, height, fps, bitRate, level, 1, false, output, onFailure);
  }

  public static AvcSurfaceEncoder start(int width, int height, int fps, int bitRate, int level,
      int keyframeIntervalSeconds, boolean requireHardware,
      EncodedOutput output, Consumer<Throwable> onFailure) throws IOException {
    MediaFormat format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
    format.setInteger(MediaFormat.KEY_COLOR_FORMAT,
        MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
    format.setInteger(MediaFormat.KEY_BIT_RATE, bitRate);
    format.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
    format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, keyframeIntervalSeconds);
    if (Build.VERSION.SDK_INT >= 29) format.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0);
    format.setInteger(MediaFormat.KEY_LEVEL, level);
    format.setInteger(MediaFormat.KEY_PROFILE,
        MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline);
    MediaCodecList encoders = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
    String name = encoders.findEncoderForFormat(format);
    if (name == null) {
      format.setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
      name = encoders.findEncoderForFormat(format);
    }
    if (name == null) {
      throw new IllegalStateException("No AVC Surface encoder for " + width + "×" + height);
    }

    MediaCodec codec = MediaCodec.createByCodecName(name);
    HandlerThread callbacks = new HandlerThread("AVC encoder callbacks");
    Drain drain = new Drain(output, onFailure);
    Surface input = null;
    try {
      boolean hardware = Build.VERSION.SDK_INT >= 29 && codec.getCodecInfo().isHardwareAccelerated();
      if (requireHardware && !hardware) {
        throw new IllegalStateException("AVC hardware encoder is unavailable. Selected " + name);
      }
      Log.i("DataMediaCodec", "AVC encode " + name + " hardware=" + hardware
          + " " + width + "x" + height);
      callbacks.start();
      codec.setCallback(drain, new Handler(callbacks.getLooper()));
      codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
      input = codec.createInputSurface();
      codec.start();
      return new AvcSurfaceEncoder(codec, input, callbacks, drain);
    } catch (RuntimeException | LinkageError failure) {
      drain.stopDelivering();
      try {
        release(codec, input, callbacks);
      } catch (RuntimeException | LinkageError cleanupFailure) {
        failure.addSuppressed(cleanupFailure);
      }
      throw failure;
    }
  }

  /** The encoder owns this Surface. Finish rendering before closing the encoder. */
  public Surface inputSurface() {
    return input;
  }

  public void requestKeyframe() {
    if (!closed.get()) {
      new Handler(callbackThread.getLooper()).post(() -> {
        try {
          if (!closed.get()) drain.requestKeyframe(codec);
        } catch (RuntimeException | LinkageError failure) {
          drain.fail(failure);
        }
      });
    }
  }

  public void finish() throws InterruptedException {
    if (!closed.get()) {
      codec.signalEndOfInputStream();
      if (!drain.eos.await(2, TimeUnit.SECONDS)) {
        throw new IllegalStateException("Timed out draining the AVC encoder");
      }
      if (drain.failure != null) throw new IllegalStateException("AVC encoding failed", drain.failure);
    }
  }

  @Override public void close() {
    if (closed.compareAndSet(false, true)) {
      drain.stopDelivering();
      release(codec, input, callbackThread);
    }
  }

  private static void release(MediaCodec codec, Surface input, HandlerThread callbacks) {
    callbacks.quitSafely();
    boolean interrupted = false;
    try {
      if (callbacks != Thread.currentThread()) {
        while (callbacks.isAlive()) {
          try {
            callbacks.join();
          } catch (InterruptedException interruption) {
            interrupted = true;
          }
        }
      }
      codec.release();
    } finally {
      try {
        if (input != null) input.release();
      } finally {
        if (interrupted) Thread.currentThread().interrupt();
      }
    }
  }

  private static final class Drain extends MediaCodec.Callback {
    private static final long KEYFRAME_REQUEST_INTERVAL_MS = 500;
    private final EncodedOutput output;
    private final Consumer<Throwable> onFailure;
    private final AtomicBoolean delivering = new AtomicBoolean(true);
    private final CountDownLatch eos = new CountDownLatch(1);
    private volatile Throwable failure;
    private long lastKeyframeRequestMs = -KEYFRAME_REQUEST_INTERVAL_MS;

    Drain(EncodedOutput output, Consumer<Throwable> onFailure) {
      this.output = output;
      this.onFailure = onFailure;
    }

    @Override public void onInputBufferAvailable(MediaCodec codec, int index) {}

    @Override public void onOutputFormatChanged(MediaCodec codec, MediaFormat format) {
      try {
        sendConfig(format, "csd-0");
        sendConfig(format, "csd-1");
      } catch (RuntimeException | LinkageError failure) {
        fail(failure);
      }
    }

    private void sendConfig(MediaFormat format, String key) {
      if (!delivering.get()) return;
      ByteBuffer config = format.getByteBuffer(key);
      if (config != null && config.hasRemaining()) {
        send(config, config.position(), config.remaining(), 0, true);
      }
    }

    @Override public void onOutputBufferAvailable(MediaCodec codec, int index,
        MediaCodec.BufferInfo info) {
      try {
        boolean requestKeyframe = false;
        try {
          if (delivering.get() && info.size > 0) {
            ByteBuffer buffer = codec.getOutputBuffer(index);
            boolean config = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0;
            if (buffer != null) {
              requestKeyframe = send(buffer, info.offset, info.size, info.presentationTimeUs, config);
            }
          }
        } finally {
          codec.releaseOutputBuffer(index, false);
        }
        if (requestKeyframe && delivering.get()) requestKeyframe(codec);
        if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) eos.countDown();
      } catch (RuntimeException | LinkageError failure) {
        fail(failure);
      }
    }

    private void requestKeyframe(MediaCodec codec) {
      long now = SystemClock.elapsedRealtime();
      if (now - lastKeyframeRequestMs < KEYFRAME_REQUEST_INTERVAL_MS) return;
      Bundle parameters = new Bundle();
      parameters.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
      codec.setParameters(parameters);
      lastKeyframeRequestMs = now;
    }

    @Override public void onError(MediaCodec codec, MediaCodec.CodecException error) {
      fail(error);
    }

    private boolean send(ByteBuffer buffer, int offset, int size, long ptsUs, boolean config) {
      if (!buffer.isDirect()) {
        ByteBuffer slice = buffer.duplicate();
        slice.position(offset).limit(offset + size);
        buffer = ByteBuffer.allocateDirect(size).put(slice);
        offset = 0;
      }
      return output.packet(buffer, offset, size, ptsUs, config);
    }

    void stopDelivering() {
      delivering.set(false);
    }

    private void fail(Throwable failure) {
      boolean notify = delivering.compareAndSet(true, false);
      if (notify) this.failure = failure;
      eos.countDown();
      if (notify) onFailure.accept(failure);
    }
  }
}
