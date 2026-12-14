// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.codec;

import android.media.MediaCodec;
import android.media.MediaFormat;
import android.os.Handler;
import android.os.HandlerThread;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Owns the writable part of a block. Each queued range belongs to the codec until consumed. */
final class AvcLinearInput extends MediaCodec.Callback implements AutoCloseable {
  private static final int MIN_RANGE_BYTES = 64 * 1024;
  private static final int RANGES_PER_BLOCK = 4;

  static final class Output {
    final int index;
    final int size;
    final long pts;
    final int flags;

    Output(int index, MediaCodec.BufferInfo info) {
      this.index = index;
      size = info.size;
      pts = info.presentationTimeUs;
      flags = info.flags;
    }
  }

  private final int maxInputSize;
  private final String[] codecNames;
  private final HandlerThread callbacks = new HandlerThread("AVC LinearBlock callbacks");
  private final ConcurrentLinkedQueue<Integer> inputs = new ConcurrentLinkedQueue<>();
  private final ConcurrentLinkedQueue<Output> outputs = new ConcurrentLinkedQueue<>();
  private Handler callbackHandler;
  private volatile MediaCodec.CodecException failure;
  private MediaCodec.LinearBlock block;
  private ByteBuffer mapped;
  private int rangeSize;
  private int nextOffset;

  AvcLinearInput(MediaCodec codec, int maxInputSize) {
    this.maxInputSize = maxInputSize;
    codecNames = new String[] {codec.getCanonicalName()};
  }

  void attach(MediaCodec codec) {
    allocate(1);
    callbacks.start();
    callbackHandler = new Handler(callbacks.getLooper());
    codec.setCallback(this, callbackHandler);
  }

  boolean queue(MediaCodec codec, int size, long pts, int flags,
      AvcSurfaceDecoder.InputWriter writer) {
    checkFailure();
    Integer index = inputs.poll();
    if (index == null) return false;
    if (size > rangeSize || nextOffset == mapped.capacity()) allocate(size);
    if (writer != null && writer.write(mapped, nextOffset) != size) {
      throw new IllegalStateException("Couldn't fill the AVC LinearBlock input range");
    }
    codec.getQueueRequest(index).setLinearBlock(block, nextOffset, size)
        .setPresentationTimeUs(pts).setFlags(flags).queue();
    nextOffset += rangeSize;
    return true;
  }

  Output pollOutput() {
    checkFailure();
    return outputs.poll();
  }

  void flush(MediaCodec codec) {
    codec.flush();
    // Drain the handler's outstanding callbacks while the codec is flushed.
    // After start(), only indices from the new generation may be used.
    CountDownLatch discarded = new CountDownLatch(1);
    if (!callbackHandler.post(() -> {
      inputs.clear();
      outputs.clear();
      discarded.countDown();
    })) {
      throw new IllegalStateException("AVC LinearBlock callback thread is unavailable");
    }
    try {
      if (!discarded.await(250, TimeUnit.MILLISECONDS)) {
        throw new IllegalStateException("Timed out draining AVC LinearBlock callbacks");
      }
    } catch (InterruptedException error) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Interrupted while flushing AVC LinearBlock", error);
    }
    checkFailure();
    codec.start();
  }

  private void allocate(int size) {
    releaseBlock();
    int minimum = Math.max(size, Math.min(MIN_RANGE_BYTES, maxInputSize));
    rangeSize = (int) Math.min(maxInputSize, 2L * Integer.highestOneBit(minimum - 1));
    rangeSize = Math.max(minimum, rangeSize);
    int capacity = rangeSize * Math.min(RANGES_PER_BLOCK, maxInputSize / rangeSize);
    block = MediaCodec.LinearBlock.obtain(capacity, codecNames);
    mapped = Objects.requireNonNull(block.map());
    if (!mapped.isDirect() || mapped.isReadOnly() || mapped.capacity() < capacity) {
      throw new IllegalStateException("Invalid AVC LinearBlock mapping");
    }
    mapped.clear();
    mapped.limit(capacity);
    mapped = mapped.slice();
    nextOffset = 0;
  }

  private void releaseBlock() {
    if (block != null) {
      MediaCodec.LinearBlock retired = block;
      block = null;
      mapped = null;
      // The framework keeps the queued C2 buffer ranges alive after recycle().
      retired.recycle();
    }
  }

  private void checkFailure() {
    MediaCodec.CodecException error = failure;
    if (error != null) throw error;
  }

  @Override public void onInputBufferAvailable(MediaCodec codec, int index) {
    inputs.add(index);
  }

  @Override public void onOutputBufferAvailable(MediaCodec codec, int index,
      MediaCodec.BufferInfo info) {
    outputs.add(new Output(index, info));
  }

  @Override public void onOutputFormatChanged(MediaCodec codec, MediaFormat format) {}

  @Override public void onError(MediaCodec codec, MediaCodec.CodecException error) {
    failure = error;
  }

  @Override public void close() {
    try {
      releaseBlock();
    } finally {
      callbacks.quitSafely();
    }
  }
}
