package org.lingxi.datagraph.camera;

import android.content.Intent;
import java.util.List;

final class CameraVisionPreset {
  private static final String SINGLE_MODEL = "yolo26n_batch1.tflite";
  private static final String SAHI_MODEL = "yolo26n_batch2.tflite";

  final String subgraph;
  final String model;
  final String precompiledModel;
  final boolean tracks;

  private CameraVisionPreset(
      String subgraph, String model, String precompiledModel, boolean tracks) {
    this.subgraph = subgraph;
    this.model = model;
    this.precompiledModel = precompiledModel;
    this.tracks = tracks;
  }

  static CameraVisionPreset select(Intent intent, List<String> assets) {
    boolean hasSingle = assets.contains(SINGLE_MODEL);
    boolean hasSahi = assets.contains(SAHI_MODEL);
    String requestedDetector = intent.getStringExtra("detector");
    boolean yolo;
    if (requestedDetector == null) {
      yolo = hasSingle || hasSahi;
    } else if ("yolo26".equals(requestedDetector) || "ssd_lite".equals(requestedDetector)) {
      yolo = "yolo26".equals(requestedDetector);
    } else {
      throw new IllegalArgumentException("Choose detector yolo26 or ssd_lite.");
    }

    String requestedLayout = intent.getStringExtra("tile_mode");
    boolean single;
    if (requestedLayout == null) {
      single = yolo && hasSingle && !hasSahi;
    } else if ("single".equals(requestedLayout) || "sahi".equals(requestedLayout)) {
      single = "single".equals(requestedLayout);
    } else {
      throw new IllegalArgumentException("Choose tile_mode single or sahi.");
    }

    String tracker = intent.getStringExtra("tracker");
    String suffix;
    switch (tracker == null ? "botsort" : tracker) {
      case "none":
        suffix = "";
        break;
      case "botsort":
        suffix = "Botsort";
        break;
      case "boxtracker":
        suffix = "Boxtracker";
        break;
      default:
        throw new IllegalArgumentException("Choose tracker none, botsort or boxtracker.");
    }
    String subgraph = "DataGraph" + (yolo ? "Yolo26" : "SsdLite")
        + (single ? "Detect" : "SahiDetect") + suffix;
    if (!yolo) {
      return new CameraVisionPreset(subgraph, null, null, !suffix.isEmpty());
    }
    String model = single ? SINGLE_MODEL : SAHI_MODEL;
    if (!assets.contains(model)) {
      throw new IllegalArgumentException("The APK does not contain " + model);
    }
    String aot = model.replace(".tflite", "_sm8650.tflite");
    return new CameraVisionPreset(subgraph, model, assets.contains(aot) ? aot : null,
        !suffix.isEmpty());
  }
}
