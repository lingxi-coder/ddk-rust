// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

final class WebRtcNative {
  static {
    System.loadLibrary("data_graph_sample");
  }

  private WebRtcNative() {}

  static native long start(String settings);
  static native String status(long handle);
  static native boolean packet(long handle, long data, int size, long owner, long release,
      long timestampUs, boolean idr);
  static native boolean takeKeyframeRequest(long handle);
  static native void stop(long handle);
}
