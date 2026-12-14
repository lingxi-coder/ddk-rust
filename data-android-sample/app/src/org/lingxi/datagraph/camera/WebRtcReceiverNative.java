// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

final class WebRtcReceiverNative {
  static {
    System.loadLibrary("data_graph_sample");
  }

  private WebRtcReceiverNative() {}

  static native long start(String settings, boolean retainFragments);
  static native String status(long handle);
  static native int takeFrame(long handle, long[] metadata);
  static native void requestKeyframe(long handle);
  static native void stop(long handle);
}
