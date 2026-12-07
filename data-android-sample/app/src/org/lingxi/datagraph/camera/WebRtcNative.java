// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import java.nio.ByteBuffer;

final class WebRtcNative {
  static {
    System.loadLibrary("data_graph_sample");
  }

  private WebRtcNative() {}

  static native long start(String settings);
  static native String status(long handle);
  static native boolean packet(long handle, ByteBuffer bytes, int offset, int size,
      long timestampUs, boolean codecConfig);
  static native void stop(long handle);
}
