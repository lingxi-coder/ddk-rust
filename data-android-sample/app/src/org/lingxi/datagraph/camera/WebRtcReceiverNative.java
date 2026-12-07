// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import java.nio.ByteBuffer;

final class WebRtcReceiverNative {
  static {
    System.loadLibrary("data_graph_sample");
  }

  private WebRtcReceiverNative() {}

  static native long start(String settings);
  static native String status(long handle);
  static native int peek(long handle, long[] metadata);
  static native byte[] parameterSet(long handle, int index);
  static native int copy(long handle, ByteBuffer output);
  static native void stop(long handle);
}
