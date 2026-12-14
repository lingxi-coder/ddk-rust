package org.lingxi.datagraph.camera;

final class DataGraphNative {
  static {
    System.loadLibrary("data_graph_sample");
  }

  private DataGraphNative() {}

  static native String setRunning(MediaPipeSurfaceNode endpoint, boolean running);
  static native boolean hasWebRtc();
}
