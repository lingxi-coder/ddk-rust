// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import android.os.SystemClock;
import android.util.Size;
import android.view.Surface;
import java.io.IOException;
import java.util.function.Consumer;
import org.json.JSONException;
import org.json.JSONObject;
import org.lingxi.datagraph.codec.AvcSurfaceDecoder;

/** Receives compressed remote pictures, then gives the decoded frames to a graph input Surface. */
final class WebRtcSurfaceInput implements MediaPipeSurfaceNode.SurfaceInput {
  private static final int MAX_FRAME_BYTES = 4 * 1024 * 1024;
  private final Consumer<String> onStatus;
  private String settings;
  private Thread worker;
  private volatile boolean closed;

  WebRtcSurfaceInput(String settings, Consumer<String> onStatus) {
    this.settings = settings;
    this.onStatus = onStatus;
  }

  @Override public void start(Surface surface, Consumer<Size> onSize, Consumer<Throwable> onError) {
    String config = settings;
    settings = null;
    worker = new Thread(() -> run(surface, config, onSize, onError), "DG remote AVC decoder");
    worker.start();
  }

  private void run(Surface surface, String config, Consumer<Size> onSize, Consumer<Throwable> onError) {
    if (closed) return;
    long handle = 0;
    AvcSurfaceDecoder decoder = null;
    try {
      handle = WebRtcReceiverNative.start(config);
      long receiver = handle;
      long[] frame = new long[4]; // PTS in microseconds, width, height, decoder generation.
      long generation = 0;
      long nextStatusCheck = 0;
      while (!closed) {
        long now = SystemClock.elapsedRealtime();
        if (now >= nextStatusCheck) {
          JSONObject status = new JSONObject(WebRtcReceiverNative.status(handle));
          String state = status.getString("state");
          String message = status.getString("message");
          if ("failed".equals(state) || "closed".equals(state)) {
            throw new IllegalStateException(message);
          }
          if (decoder == null) onStatus.accept(message);
          nextStatusCheck = now + 250;
        }

        int size = WebRtcReceiverNative.peek(handle, frame);
        if (size > 0 && generation != frame[3]) {
          if (decoder != null) {
            AvcSurfaceDecoder previous = decoder;
            decoder = null;
            previous.close();
          }
          Size dimensions = new Size((int) frame[1], (int) frame[2]);
          onSize.accept(dimensions);
          decoder = AvcSurfaceDecoder.start(surface, dimensions.getWidth(), dimensions.getHeight(),
              MAX_FRAME_BYTES, WebRtcReceiverNative.parameterSet(handle, 0),
              WebRtcReceiverNative.parameterSet(handle, 1));
          generation = frame[3];
        }
        if (decoder != null) {
          decoder.drain();
          if (size > 0 && decoder.queue(size, frame[0], input -> WebRtcReceiverNative.copy(receiver, input))) {
            continue;
          }
        }
        Thread.sleep(decoder == null ? 15 : 4);
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    } catch (IOException | JSONException | RuntimeException | LinkageError failure) {
      if (!closed) onError.accept(failure);
    } finally {
      try {
        if (decoder != null) decoder.close();
      } finally {
        if (handle != 0) WebRtcReceiverNative.stop(handle);
      }
    }
  }

  @Override public void close() {
    closed = true;
    settings = null;
    if (worker != null) worker.interrupt();
  }

  @Override public void awaitClosed() {
    if (worker == null) return;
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
}
