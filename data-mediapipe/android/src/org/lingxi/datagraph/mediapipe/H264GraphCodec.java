// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.mediapipe;

import android.graphics.SurfaceTexture;
import android.os.Build;
import android.os.Trace;
import android.util.Log;
import android.view.Surface;
import com.google.mediapipe.components.ExternalTextureConverter;
import com.google.mediapipe.framework.Graph;
import com.google.mediapipe.framework.GraphGlSyncToken;
import com.google.mediapipe.framework.GraphTextureFrame;
import com.google.mediapipe.framework.Packet;
import com.google.mediapipe.framework.TextureFrame;
import java.io.IOException;
import java.nio.ByteBuffer;
import javax.microedition.khronos.egl.EGL10;
import javax.microedition.khronos.egl.EGLContext;
import org.lingxi.datagraph.codec.AvcSurfaceDecoder;

/** Android integration for a MediaPipe graph that contains the H.264 nodes. */
public final class H264GraphCodec {
  private static final int MAX_ACCESS_UNIT_BYTES = 4 * 1024 * 1024;

  private H264GraphCodec() {}

  /** Register the Java backend after loading the MediaPipe JNI library. */
  public static native void initialize();

  public static Packet createAccessUnit(Graph graph, ByteBuffer bytes, int size,
      boolean idr, boolean discontinuity) {
    if (!bytes.isDirect() || size <= 0 || size > bytes.remaining()
        || size > MAX_ACCESS_UNIT_BYTES) {
      throw new IllegalArgumentException("Invalid Annex B access unit");
    }
    return Packet.create(nativeCreateAccessUnit(graph.getNativeHandle(), bytes.slice(),
        size, idr, discontinuity));
  }

  /** Transfers ownership of one native transport buffer to the graph. */
  public static Packet adoptAccessUnit(Graph graph, long data, int size, long owner,
      long release, boolean idr, boolean discontinuity) {
    return Packet.create(nativeAdoptAccessUnit(graph.getNativeHandle(), data, size, owner,
        release, idr, discontinuity));
  }

  /** Whether WebRTC can retain RTP slices until the hardware decoder supplies an input block. */
  public static boolean acceptsFragmentedWebRtcInput() {
    return AvcSurfaceDecoder.supportsLinearInput();
  }

  /** Transfers the RTP slices and the writer that assembles them into a decoder input buffer. */
  public static Packet adoptFragmentedAccessUnit(Graph graph, int size, long owner, long release,
      long writer, long config, int configSize, boolean idr, boolean discontinuity) {
    return Packet.create(nativeAdoptFragmentedAccessUnit(graph.getNativeHandle(), size, owner,
        release, writer, config, configSize, idr, discontinuity));
  }

  /** A view of the encoded bytes. Read it before the graph callback returns. */
  public static ByteBuffer bytes(Packet packet) {
    return nativeBytes(packet.getNativeHandle()).asReadOnlyBuffer();
  }

  /** Export data, length, owner, release callback and IDR flag to a native consumer. */
  public static void retainAccessUnit(Packet packet, long[] metadata) {
    nativeRetainAccessUnit(packet.getNativeHandle(), metadata);
  }

  /** The start, stop and keyframe commands use 1, 0 and 2 respectively. */
  public static void control(Graph graph, String stream, int command, long timestamp) {
    Packet packet = Packet.create(nativeCreateControl(graph.getNativeHandle(), command));
    try {
      graph.addPacketToInputStream(stream, packet, timestamp);
    } finally {
      packet.release();
    }
  }

  private static EGLContext currentContext() {
    EGLContext context = ((EGL10) EGLContext.getEGL()).eglGetCurrentContext();
    if (context == EGL10.EGL_NO_CONTEXT) {
      throw new IllegalStateException("The H.264 backend needs the graph's EGL context");
    }
    return context;
  }

  private static MediaPipeAvcEncoder createEncoder(long owner, int width, int height, int fps,
      int bitRate, int interval, boolean hardware) {
    return new MediaPipeAvcEncoder(currentContext(), width, height, fps, bitRate, interval,
        hardware, false,
        (data, offset, length, pts, config) -> encoderOutput(owner, data, offset, length, pts, config),
        pts -> dropped(owner, pts),
        error -> failed(owner, error.toString()));
  }

  private static void offer(MediaPipeAvcEncoder encoder, long texture, long pts, float[] transform) {
    encoder.offer(new GraphTextureFrame(texture, pts, true), transform);
  }

  private static void closeEncoder(MediaPipeAvcEncoder encoder, boolean drain) {
    if (drain) encoder.finish();
    else encoder.close();
    encoder.awaitClosed();
  }

  private static void requestKeyframe(MediaPipeAvcEncoder encoder) {
    encoder.requestKeyframe();
  }

  private static Decoder createDecoder(long owner, EGLContext sharedContext) {
    return new Decoder(owner, sharedContext);
  }

  private static void releaseTexture(TextureFrame frame, long syncToken) {
    if (syncToken == 0) frame.release();
    else frame.release(new GraphGlSyncToken(syncToken));
  }

  private static final class Decoder {
    // Status values shared with the native decoder worker.
    private static final int FALLBACK = -1;
    private static final int WAITING = 0;
    private static final int READY = 1;
    private final ExternalTextureConverter converter;
    private final Surface surface;
    private long owner;
    private AvcSurfaceDecoder codec;
    private boolean linearDisabled;

    Decoder(long owner, EGLContext sharedContext) {
      converter = new ExternalTextureConverter(sharedContext, 1, timestamp -> timestamp);
      if (!converter.supportsExternalTexture()) {
        converter.close();
        throw new IllegalStateException("H.264 decode requires an OES texture consumer");
      }
      this.owner = owner;
      converter.setUncaughtExceptionHandler((thread, error) -> onFailure(error));
      converter.setUseExternalTexture(true);
      converter.setFlipY(true);
      surface = new Surface(converter.getSurfaceTexture());
      converter.setConsumer(this::onTexture);
    }

    private synchronized void onFailure(Throwable error) {
      if (owner != 0) failed(owner, error.toString());
    }

    private synchronized void onTexture(TextureFrame frame) {
      float[] transform = frame.getExternalTextureTransform();
      if (owner == 0 || transform == null || !decoderOutput(owner, frame, frame.getTextureName(),
          frame.getWidth(), frame.getHeight(), frame.getTimestamp(), transform)) {
        frame.release();
      }
    }

    void configure(int width, int height, byte[] sps, byte[] pps, boolean hardware,
        boolean fragmented)
        throws IOException {
      if (codec != null) {
        codec.close();
        codec = null;
      }
      SurfaceTexture texture = converter.getSurfaceTexture();
      texture.setDefaultBufferSize(width, height);
      converter.setRotationAndDestinationSize(Surface.ROTATION_0, width, height);
      boolean preferLinear = fragmented && !linearDisabled;
      codec = AvcSurfaceDecoder.start(surface, width, height, MAX_ACCESS_UNIT_BYTES,
          sps, pps, hardware, preferLinear);
      if (preferLinear && !codec.usesLinearInput()) linearDisabled = true;
    }

    int queue(ByteBuffer accessUnit, int size, long fragmented, long pts) {
      boolean tracing = Build.VERSION.SDK_INT < 29 || Trace.isEnabled();
      if (tracing) Trace.beginSection("DG AVC decode input " + pts);
      try {
        boolean queued = codec.queue(size, pts, (codecInput, offset) -> {
          if (tracing) Trace.beginSection((fragmented == 0
              ? "DG AVC codec compressed copy " : "DG AVC input RTP assembly ") + size);
          try {
            if (fragmented != 0) return nativeWriteAccessUnit(fragmented, codecInput, offset);
            codecInput.clear();
            codecInput.position(offset);
            codecInput.put(accessUnit);
            return size;
          } finally {
            if (tracing) Trace.endSection();
          }
        });
        return queued ? READY : WAITING;
      } catch (RuntimeException | LinkageError failure) {
        return fallback(failure);
      } finally {
        if (tracing) Trace.endSection();
      }
    }

    int drain() {
      try {
        return codec != null && codec.drainOneToSurface() ? READY : WAITING;
      } catch (RuntimeException | LinkageError failure) {
        return fallback(failure);
      }
    }

    private int fallback(Throwable failure) {
      if (codec == null || !codec.usesLinearInput()) {
        if (failure instanceof LinkageError) throw (LinkageError) failure;
        throw (RuntimeException) failure;
      }
      linearDisabled = true;
      AvcSurfaceDecoder failed = codec;
      codec = null;
      try {
        failed.close();
      } catch (RuntimeException | LinkageError cleanup) {
        failure.addSuppressed(cleanup);
      }
      Log.w("DataMediaCodec", "AVC LinearBlock failed, waiting for an IDR for ByteBuffer input",
          failure);
      return FALLBACK;
    }

    long lastRenderedPts() {
      return codec == null ? -1 : codec.lastRenderedPts();
    }

    int signalEnd(long pts) {
      try {
        return codec == null || codec.signalEnd(pts) ? READY : WAITING;
      } catch (RuntimeException | LinkageError failure) {
        return fallback(failure);
      }
    }

    boolean flush() {
      if (codec == null) return false;
      try {
        codec.flush();
        return true;
      } catch (RuntimeException | LinkageError failure) {
        fallback(failure);
        return false;
      }
    }

    void close() {
      synchronized (this) {
        owner = 0;
      }
      try {
        if (codec != null) codec.close();
      } finally {
        // A downstream packet can still hold the last OES lease after graph
        // shutdown starts. The converter releases its texture after that lease.
        Thread release = new Thread(() -> {
          try {
            converter.close();
          } finally {
            surface.release();
          }
        }, "DG decoder Surface release");
        release.start();
      }
    }
  }

  private static native long nativeCreateAccessUnit(long graph, ByteBuffer bytes,
      int size, boolean idr, boolean discontinuity);
  private static native long nativeAdoptAccessUnit(long graph, long data, int size, long owner,
      long release, boolean idr, boolean discontinuity);
  private static native long nativeAdoptFragmentedAccessUnit(long graph, int size, long owner,
      long release, long writer, long config, int configSize, boolean idr, boolean discontinuity);
  private static native int nativeWriteAccessUnit(long accessUnit, ByteBuffer destination,
      int offset);
  private static native ByteBuffer nativeBytes(long packet);
  private static native void nativeRetainAccessUnit(long packet, long[] metadata);
  private static native long nativeCreateControl(long graph, int command);
  private static native boolean encoderOutput(long owner, ByteBuffer bytes,
      int offset, int size, long timestamp, boolean config);
  private static native boolean decoderOutput(long owner, TextureFrame frame, int name,
      int width, int height, long timestamp, float[] transform);
  private static native void dropped(long owner, long timestamp);
  private static native void failed(long owner, String message);
}
