// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import android.content.Context;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.SystemClock;
import android.os.Trace;
import android.util.Log;
import android.util.Size;
import com.google.mediapipe.framework.Graph;
import com.google.mediapipe.framework.MediaPipeException;
import com.google.mediapipe.framework.Packet;
import java.util.function.Consumer;
import org.json.JSONException;
import org.json.JSONObject;
import org.lingxi.datagraph.mediapipe.H264GraphCodec;

/** Delivers complete WebRTC access units to the graph's H.264 input. */
final class WebRtcVideoInput implements MediaPipeSurfaceNode.RemoteVideoInput {
  private static final String TAG = "DataGraphWebRtc";
  private static final String INPUT = "h264_input";
  private final Context context;
  private final Consumer<String> onStatus;
  private String settings;
  private Thread worker;
  private volatile boolean closed;
  private volatile long handle;

  WebRtcVideoInput(Context context, String settings, Consumer<String> onStatus) {
    this.context = context;
    this.settings = settings;
    this.onStatus = onStatus;
  }

  @Override public void start(Graph graph, Consumer<Size> onSize, Consumer<Throwable> onError) {
    if (closed || worker != null) return;
    String config = settings;
    settings = null;
    worker = new Thread(() -> receive(graph, config, onSize, onError), "DG WebRTC input");
    worker.start();
  }

  private void receive(Graph graph, String config, Consumer<Size> onSize,
      Consumer<Throwable> onError) {
    long call = 0;
    WifiManager.WifiLock wifi = null;
    boolean requestedLowLatency = false;
    try {
      call = WebRtcReceiverNative.start(config, H264GraphCodec.acceptsFragmentedWebRtcInput());
      handle = call;
      // PTS, dimensions, IDR, discontinuity, owner and optional RTP fragment writer.
      long[] frame = new long[11];
      long nextStatusCheck = 0;
      Size previousSize = null;
      while (!closed) {
        long now = SystemClock.elapsedRealtime();
        if (now >= nextStatusCheck) {
          String value = WebRtcReceiverNative.status(call);
          if (closed) break;
          JSONObject status = new JSONObject(value);
          String state = status.getString("state");
          String message = status.getString("message");
          if ("failed".equals(state) || "closed".equals(state)) {
            throw new IllegalStateException(message);
          }
          if ("connected".equals(state) && !requestedLowLatency) {
            requestedLowLatency = true;
            wifi = acquireLowLatencyWifi();
          }
          if (previousSize == null) onStatus.accept(message);
          nextStatusCheck = now + 250;
        }
        int size = WebRtcReceiverNative.takeFrame(call, frame);
        if (size == 0) continue;
        long pts = frame[0];
        Packet packet = frame[8] == 0
            ? H264GraphCodec.adoptAccessUnit(graph, frame[5], size, frame[6], frame[7],
                frame[3] != 0, frame[4] != 0)
            : H264GraphCodec.adoptFragmentedAccessUnit(graph, size, frame[6], frame[7],
                frame[8], frame[9], (int) frame[10], frame[3] != 0, frame[4] != 0);
        boolean tracing = Build.VERSION.SDK_INT < 29 || Trace.isEnabled();
        if (tracing) Trace.beginSection("DG AVC received AU " + pts);
        try {
          if (closed) break;
          Size dimensions = new Size((int) frame[1], (int) frame[2]);
          if (!dimensions.equals(previousSize)) {
            onSize.accept(dimensions);
            previousSize = dimensions;
          }
          graph.addPacketToInputStream(INPUT, packet, pts);
        } catch (MediaPipeException rejected) {
          if (rejected.getStatusCode() != MediaPipeException.StatusCode.UNAVAILABLE) throw rejected;
          WebRtcReceiverNative.requestKeyframe(call);
        } finally {
          packet.release();
          if (tracing) Trace.endSection();
        }
      }
    } catch (JSONException | RuntimeException | LinkageError failure) {
      if (!closed) onError.accept(failure);
    } finally {
      handle = 0;
      try {
        if (call != 0) WebRtcReceiverNative.stop(call);
      } finally {
        if (wifi != null) wifi.release();
      }
    }
  }

  private WifiManager.WifiLock acquireLowLatencyWifi() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null;
    WifiManager manager = context.getSystemService(WifiManager.class);
    if (manager == null) return null;
    try {
      WifiManager.WifiLock lock = manager.createWifiLock(
          WifiManager.WIFI_MODE_FULL_LOW_LATENCY, "DDK WebRTC receive");
      lock.acquire();
      return lock;
    } catch (SecurityException | IllegalStateException | UnsupportedOperationException error) {
      Log.w(TAG, "Wi-Fi low-latency lock is unavailable", error);
      return null;
    }
  }

  @Override public void requestKeyframe() {
    long call = handle;
    if (!closed && call != 0) WebRtcReceiverNative.requestKeyframe(call);
  }

  @Override public void close() {
    closed = true;
    settings = null;
    long call = handle;
    if (call != 0) WebRtcReceiverNative.stop(call);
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
