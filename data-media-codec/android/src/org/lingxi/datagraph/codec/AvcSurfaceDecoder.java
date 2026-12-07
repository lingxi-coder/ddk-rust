// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.codec;

import android.media.MediaCodec;
import android.media.MediaFormat;
import android.view.Surface;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.function.ToIntFunction;

/** Single-threaded AVC decoder. Frames go straight to the supplied output Surface. */
public final class AvcSurfaceDecoder implements AutoCloseable {
  private final MediaCodec codec;
  private final MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();

  private AvcSurfaceDecoder(MediaCodec codec) {
    this.codec = codec;
  }

  public static AvcSurfaceDecoder start(Surface output, int width, int height, int maxInputSize,
      byte[] sps, byte[] pps) throws IOException {
    MediaFormat format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
    format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, maxInputSize);
    format.setByteBuffer("csd-0", ByteBuffer.wrap(Objects.requireNonNull(sps)));
    format.setByteBuffer("csd-1", ByteBuffer.wrap(Objects.requireNonNull(pps)));
    MediaCodec codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
    try {
      codec.configure(format, output, null, 0);
      codec.start();
      return new AvcSurfaceDecoder(codec);
    } catch (RuntimeException | LinkageError failure) {
      try {
        codec.release();
      } catch (RuntimeException cleanup) {
        failure.addSuppressed(cleanup);
      }
      throw failure;
    }
  }

  /** Fill the codec's input buffer directly. The first access unit must be an IDR with SPS/PPS. */
  public boolean queue(int size, long ptsUs, ToIntFunction<ByteBuffer> fill) {
    int index = codec.dequeueInputBuffer(0);
    if (index < 0) return false;
    ByteBuffer input = Objects.requireNonNull(codec.getInputBuffer(index));
    input.clear();
    if (size > input.remaining() || fill.applyAsInt(input) != size) {
      throw new IllegalStateException("Couldn't fill the AVC decoder input buffer");
    }
    codec.queueInputBuffer(index, 0, size, ptsUs, 0);
    return true;
  }

  /** Return each available output buffer to the codec and render it to the Surface. */
  public void drain() {
    while (true) {
      int index = codec.dequeueOutputBuffer(info, 0);
      if (index >= 0) {
        codec.releaseOutputBuffer(index, (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0);
      } else if (index != MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
        return;
      }
    }
  }

  @Override public void close() {
    codec.release();
  }
}
