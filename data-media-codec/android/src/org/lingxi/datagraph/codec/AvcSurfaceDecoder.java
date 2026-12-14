// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.codec;

import android.media.MediaCodec;
import android.media.MediaFormat;
import android.os.Build;
import android.os.Trace;
import android.util.Log;
import android.view.Surface;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.function.ToIntFunction;

/** Single-threaded AVC decoder. Frames go straight to the supplied output Surface. */
public final class AvcSurfaceDecoder implements AutoCloseable {
  private static final String TAG = "DataMediaCodec";

  @FunctionalInterface
  public interface InputWriter {
    int write(ByteBuffer buffer, int offset);
  }

  private final MediaCodec codec;
  private final AvcLinearInput linear;
  private final int maxInputSize;
  private final MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
  private long lastRenderedPts = -1;

  private AvcSurfaceDecoder(MediaCodec codec, AvcLinearInput linear, int maxInputSize) {
    this.codec = codec;
    this.linear = linear;
    this.maxInputSize = maxInputSize;
  }

  /** Probe the default AVC decoder before choosing how the transport assembles RTP. */
  public static boolean supportsLinearInput() {
    if (Build.VERSION.SDK_INT < 30) return false;
    try {
      MediaCodec codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
      try {
        return canUseLinearInput(codec, isHardware(codec));
      } finally {
        codec.release();
      }
    } catch (IOException | RuntimeException | LinkageError error) {
      Log.w(TAG, "AVC LinearBlock capability probe failed", error);
      return false;
    }
  }

  public static AvcSurfaceDecoder start(Surface output, int width, int height, int maxInputSize,
      byte[] sps, byte[] pps) throws IOException {
    return start(output, width, height, maxInputSize, sps, pps, false);
  }

  public static AvcSurfaceDecoder start(Surface output, int width, int height, int maxInputSize,
      byte[] sps, byte[] pps, boolean requireHardware) throws IOException {
    return start(output, width, height, maxInputSize, sps, pps, requireHardware, false);
  }

  public static AvcSurfaceDecoder start(Surface output, int width, int height, int maxInputSize,
      byte[] sps, byte[] pps, boolean requireHardware, boolean preferLinear) throws IOException {
    if (maxInputSize <= 0) throw new IllegalArgumentException("Invalid AVC input size");
    MediaFormat format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
    format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, maxInputSize);
    format.setByteBuffer("csd-0", ByteBuffer.wrap(Objects.requireNonNull(sps)));
    format.setByteBuffer("csd-1", ByteBuffer.wrap(Objects.requireNonNull(pps)));
    try {
      return open(output, format, maxInputSize, requireHardware, preferLinear);
    } catch (RuntimeException | LinkageError error) {
      if (!preferLinear) throw error;
      Log.w(TAG, "AVC LinearBlock setup failed, using ByteBuffer input", error);
      return open(output, format, maxInputSize, requireHardware, false);
    }
  }

  private static boolean isHardware(MediaCodec codec) {
    return Build.VERSION.SDK_INT >= 29 && codec.getCodecInfo().isHardwareAccelerated();
  }

  private static boolean canUseLinearInput(MediaCodec codec, boolean hardware) {
    return Build.VERSION.SDK_INT >= 30 && hardware && MediaCodec.LinearBlock
        .isCodecCopyFreeCompatible(new String[] {codec.getCanonicalName()});
  }

  private static AvcSurfaceDecoder open(Surface output, MediaFormat format, int maxInputSize,
      boolean requireHardware, boolean preferLinear) throws IOException {
    MediaCodec codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
    AvcLinearInput linear = null;
    try {
      boolean hardware = isHardware(codec);
      if (requireHardware && !hardware) {
        throw new IllegalStateException("AVC hardware decoder is unavailable. Selected "
            + codec.getName());
      }
      if (preferLinear && canUseLinearInput(codec, hardware)) {
        linear = new AvcLinearInput(codec, maxInputSize);
        linear.attach(codec);
      }
      codec.configure(format, output, null, linear == null ? 0
          : MediaCodec.CONFIGURE_FLAG_USE_BLOCK_MODEL);
      codec.start();
      Log.i(TAG, "AVC decode " + codec.getName() + " hardware=" + hardware
          + " " + format.getInteger(MediaFormat.KEY_WIDTH) + "x"
          + format.getInteger(MediaFormat.KEY_HEIGHT) + " input="
          + (linear == null ? "byte-buffer" : "linear-block"));
      return new AvcSurfaceDecoder(codec, linear, maxInputSize);
    } catch (RuntimeException | LinkageError failure) {
      try {
        release(codec, linear);
      } catch (RuntimeException | LinkageError cleanup) {
        failure.addSuppressed(cleanup);
      }
      throw failure;
    }
  }

  /** Fill the codec's input buffer directly. The first access unit must be an IDR with SPS/PPS. */
  public boolean queue(int size, long ptsUs, ToIntFunction<ByteBuffer> fill) {
    return queue(size, ptsUs, (input, offset) -> {
      input.clear();
      input.position(offset);
      return fill.applyAsInt(input);
    });
  }

  /** Write the access unit at the supplied offset of the codec's writable buffer. */
  public boolean queue(int size, long ptsUs, InputWriter fill) {
    if (size <= 0 || size > maxInputSize) throw new IllegalArgumentException("Invalid AVC input size");
    if (linear != null) return linear.queue(codec, size, ptsUs, 0, fill);
    int index = codec.dequeueInputBuffer(0);
    if (index < 0) return false;
    ByteBuffer input = Objects.requireNonNull(codec.getInputBuffer(index));
    input.clear();
    if (size > input.remaining() || fill.write(input, 0) != size) {
      throw new IllegalStateException("Couldn't fill the AVC decoder input buffer");
    }
    codec.queueInputBuffer(index, 0, size, ptsUs, 0);
    return true;
  }

  /** Return each available output buffer to the codec and render it to the Surface. */
  public void drain() {
    drainUntilEnd();
  }

  public boolean drainUntilEnd() {
    return drainOutput(false);
  }

  /** Release at most one picture so a single-texture consumer can latch it. */
  public boolean drainOneToSurface() {
    return drainOutput(true);
  }

  private boolean drainOutput(boolean singlePicture) {
    while (true) {
      int index;
      int flags;
      int size;
      long pts;
      if (linear == null) {
        index = codec.dequeueOutputBuffer(info, 0);
        if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) continue;
        if (index < 0) return false;
        flags = info.flags;
        size = info.size;
        pts = info.presentationTimeUs;
      } else {
        AvcLinearInput.Output output = linear.pollOutput();
        if (output == null) return false;
        index = output.index;
        flags = output.flags;
        size = output.size;
        pts = output.pts;
      }
      boolean end = (flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
      boolean picture = (flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0;
      boolean render = picture && (!end || size > 0);
      boolean trace = render && (Build.VERSION.SDK_INT < 29 || Trace.isEnabled());
      if (trace) Trace.beginSection("DG AVC release to Surface " + pts);
      try {
        codec.releaseOutputBuffer(index, render);
      } finally {
        if (trace) Trace.endSection();
      }
      if (render) lastRenderedPts = pts;
      if (end) return true;
      if (render && singlePicture) return false;
    }
  }

  public long lastRenderedPts() {
    return lastRenderedPts;
  }

  public boolean signalEnd(long ptsUs) {
    if (linear != null) {
      return linear.queue(codec, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM, null);
    }
    int index = codec.dequeueInputBuffer(0);
    if (index < 0) return false;
    codec.queueInputBuffer(index, 0, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
    return true;
  }

  public void flush() {
    if (linear == null) {
      codec.flush();
    } else {
      boolean trace = Trace.isEnabled();
      if (trace) Trace.beginSection("DG AVC LinearBlock flush");
      try {
        linear.flush(codec);
      } finally {
        if (trace) Trace.endSection();
      }
    }
    lastRenderedPts = -1;
  }

  public boolean usesLinearInput() {
    return linear != null;
  }

  @Override public void close() {
    release(codec, linear);
  }

  private static void release(MediaCodec codec, AvcLinearInput linear) {
    try {
      codec.release();
    } finally {
      if (linear != null) linear.close();
    }
  }
}
