// Adapted from MediaPipe's CameraXPreviewHelper and Android basic example.
// Copyright 2019 The MediaPipe Authors.
// SPDX-License-Identifier: Apache-2.0

package org.lingxi.datagraph.camera;

import android.app.ActivityManager;
import android.graphics.SurfaceTexture;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.Trace;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;
import android.util.Size;
import android.view.Surface;
import androidx.activity.ComponentActivity;
import androidx.camera.core.CameraInfoUnavailableException;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.Preview;
import androidx.camera.core.SurfaceRequest;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.core.content.ContextCompat;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.mediapipe.calculator.proto.FlowLimiterCalculatorProto.FlowLimiterCalculatorOptions;
import com.google.mediapipe.calculator.proto.InferenceCalculatorProto.InferenceCalculatorOptions;
import com.google.mediapipe.calculator.proto.InferenceCalculatorProto.InferenceCalculatorOptions.Delegate;
import com.google.mediapipe.calculator.proto.InferenceCalculatorProto.InferenceCalculatorOptions.Delegate.LiteRt;
import com.google.mediapipe.calculator.proto.StreamingTilesToTensorBatchCalculatorProto.StreamingTilesToTensorBatchCalculatorOptions;
import com.google.mediapipe.components.ExternalTextureConverter;
import com.google.mediapipe.components.FrameProcessor;
import com.google.mediapipe.formats.proto.DetectionProto.Detection;
import com.google.mediapipe.framework.AndroidAssetUtil;
import com.google.mediapipe.framework.Graph;
import com.google.mediapipe.framework.MediaPipeException;
import com.google.mediapipe.framework.Packet;
import com.google.mediapipe.framework.PacketCreator.SyncMode;
import com.google.mediapipe.framework.PacketGetter;
import com.google.mediapipe.framework.SurfaceOutput;
import com.google.mediapipe.glutil.EglManager;
import com.google.mediapipe.proto.CalculatorOptionsProto.CalculatorOptions;
import com.google.mediapipe.proto.CalculatorProto.CalculatorGraphConfig;
import com.google.mediapipe.proto.CalculatorProto.InputStreamInfo;
import com.google.protobuf.ExtensionRegistryLite;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import mediapipe.DetectionLabelIdToTextCalculator.DetectionLabelIdToTextCalculatorOptions;
import mediapipe.GlContextOptionsOuterClass.GlContextOptions;
import mediapipe.VisionGraphOptions.DataGraphVisionOptions;
import mediapipe.YoloTensorsToDetectionsCalculator.YoloTensorsToDetectionsCalculatorOptions;
import org.lingxi.datagraph.mediapipe.H264GraphCodec;

/** One in-process MediaPipe graph from a Surface input to an Android preview surface. */
final class MediaPipeSurfaceNode {
  interface RemoteVideoInput {
    void start(Graph graph, Consumer<Size> onSize, Consumer<Throwable> onError);
    default void requestKeyframe() {}
    void close();
    void awaitClosed();
  }

  @FunctionalInterface
  interface EncodedOutput {
    boolean packet(ByteBuffer bytes, long ptsUs);
  }

  @FunctionalInterface
  interface EncodedPacketOutput {
    boolean packet(Packet packet);
  }

  private static final String TAG = "MediaPipeSurfaceNode";
  private static final String INPUT = "input_video";
  private static final String OUTPUT = "output_video";
  private static final String RESULTS = "vision_results";
  private static final String OCR_RESULTS = "ocr_results";
  private static final String SEGMENTATION_RESULTS = "segmentation_results";
  private static final String GRAPH = "tiled_detection_surface.binarypb";
  private static final String SEND_GRAPH = "webrtc_h264_send.binarypb";
  private static final String RECEIVE_GRAPH = "webrtc_h264_receive.binarypb";
  private static final String H264_OUTPUT = "h264_output";
  private static final String H264_CONTROL = "h264_control";
  private static final String H264_KEYFRAME_REQUEST = "h264_keyframe_request";
  private static final String COMPOSED = "composed_video";
  private static final String SURFACE = "preview_surface";
  private static final String FIRST_PREVIEW = "first_preview";
  private static final String GPU_PERFORMANCE_CORES = "gpu_performance_cores";
  private static final String TEST_NPU_FENCE_TIMEOUT = "test_npu_input_fence_timeout_after";
  private static final long STARTUP_TIMEOUT_MS = 15_000;
  private static final long CANCEL_DELAY_MS = 1_000;
  private static final long CLOSE_TIMEOUT_MS = 5_000;
  // MainActivity holds one session until teardown completes, bounding queued lifecycle work.
  private static final Executor LIFECYCLE =
      Executors.newSingleThreadExecutor(task -> new Thread(task, "DG lifecycle"));
  private static final Executor CANCELLATION =
      Executors.newSingleThreadExecutor(task -> new Thread(task, "DG cancel"));
  // Accessed by the single lifecycle worker.
  private static boolean assetManagerInitialized;

  private final ComponentActivity owner;
  private final Surface outputSurface;
  private final RemoteVideoInput remoteInput;
  private int targetRotation;
  private final Executor mainExecutor;
  private final Handler mainHandler = new Handler(Looper.getMainLooper());
  private final Consumer<Size> onPreviewFrameSize;
  private final Runnable onFirstFrame;
  private final Consumer<String> onVisionStatus;
  private final Consumer<Throwable> onError;
  private final Consumer<MediaPipeSurfaceNode> onCloseTimedOut;
  private final Consumer<MediaPipeSurfaceNode> onClosed;
  private final Runnable startupDeadline = this::onStartupTimeout;
  private final Runnable cancelDeadline = this::cancelGraph;
  private final Runnable closeDeadline = this::onCloseTimeout;
  private final Runnable retryVideoControl = this::flushVideoControl;
  private final AtomicBoolean receivedFrame = new AtomicBoolean();
  private final boolean directPreview;
  private final boolean directCamera;
  private final boolean frameStatsEnabled;
  private final boolean streamPreview;
  private volatile EncodedPacketOutput videoOutput;
  private long videoControlTimestamp;
  private int pendingVideoControl = -1;

  private ListenableFuture<ProcessCameraProvider> cameraProviderFuture;
  private ProcessCameraProvider cameraProvider;
  private Preview cameraPreview;
  private Graph cancellableGraph;
  private EglManager egl;
  private FrameProcessor processor;
  private SurfaceOutput previewOutput;
  private ExternalTextureConverter converter;
  private int cameraSurfaces;
  private boolean startRequested;
  private boolean preparing;
  private volatile boolean previewAttached;
  private volatile boolean stopped;
  private boolean releaseScheduled;
  private boolean closeTimedOut;
  private volatile String graphPhase = "loading native libraries";
  private long frameStatsStartedNs;
  private int previewFrames;
  private int detectionFrames;
  private boolean sharedVisionEnabled;
  private int latestDetections;
  private String ocrStatus = "OCR …";
  private String segmentationStatus = "Foreground …";

  MediaPipeSurfaceNode(
      ComponentActivity owner,
      Surface outputSurface,
      int targetRotation,
      boolean streamPreview,
      RemoteVideoInput remoteInput,
      Consumer<Size> onPreviewFrameSize,
      Runnable onFirstFrame,
      Consumer<String> onVisionStatus,
      Consumer<Throwable> onError,
      Consumer<MediaPipeSurfaceNode> onCloseTimedOut,
      Consumer<MediaPipeSurfaceNode> onClosed) {
    this.owner = owner;
    this.outputSurface = outputSurface;
    this.remoteInput = remoteInput;
    this.targetRotation = targetRotation;
    this.onPreviewFrameSize = onPreviewFrameSize;
    this.onFirstFrame = onFirstFrame;
    this.onVisionStatus = onVisionStatus;
    this.onError = onError;
    this.onCloseTimedOut = onCloseTimedOut;
    this.onClosed = onClosed;
    this.streamPreview = streamPreview;
    directPreview = streamPreview || remoteInput != null
        || !owner.getIntent().getBooleanExtra("copy_surface_pipeline", false);
    directCamera = directPreview
        && !"boxtracker".equals(owner.getIntent().getStringExtra("tracker"))
        && !owner.getIntent().getBooleanExtra("copy_camera_texture", false);
    frameStatsEnabled = owner.getIntent().getBooleanExtra("frame_stats", false);
    mainExecutor = ContextCompat.getMainExecutor(owner);
  }

  // Called by the Rust Data Graph on the activity's main thread.
  void start() {
    if (startRequested || stopped) {
      return;
    }
    startRequested = true;
    preparing = true;
    mainHandler.postDelayed(startupDeadline, STARTUP_TIMEOUT_MS);
    if (remoteInput == null) {
      try {
        cameraProviderFuture = ProcessCameraProvider.getInstance(owner.getApplicationContext());
      } catch (RuntimeException | LinkageError failure) {
        completeStartup(failure);
        return;
      }
    }
    runStartupPhase("DG graph prepare", this::prepareGraph, this::onGraphPrepared);
  }

  private void runStartupPhase(String trace, Runnable work, Consumer<Throwable> completed) {
    LIFECYCLE.execute(() -> {
      Throwable error = null;
      Trace.beginSection(trace);
      try {
        if (!stopped) {
          work.run();
        }
      } catch (RuntimeException | LinkageError failure) {
        error = failure;
      } finally {
        Trace.endSection();
      }
      Throwable result = error;
      mainExecutor.execute(() -> completed.accept(result));
    });
  }

  private void prepareGraph() {
    if (!assetManagerInitialized) {
      System.loadLibrary("mediapipe_jni");
      if (!AndroidAssetUtil.initializeNativeAssetManager(owner.getApplicationContext())) {
        throw new IllegalStateException("Couldn't initialize MediaPipe assets");
      }
      assetManagerInitialized = true;
    }
    if (streamPreview || remoteInput != null) H264GraphCodec.initialize();
    graphPhase = "creating the EGL context and camera texture";
    egl = new EglManager(null);
    if (remoteInput == null) {
      converter = new ExternalTextureConverter(egl.getContext(), 2);
      converter.setBufferPoolMaxSize(6);
      converter.setFlipY(true);
      converter.setUseExternalTexture(directCamera);
      converter.setUncaughtExceptionHandler((thread, error) -> reportError(error));
    }
    if (stopped) {
      return;
    }
    graphPhase = "assembling the graph";
    boolean useDirectCamera = remoteInput != null
        || (directCamera && converter.supportsExternalTexture());
    processor = createProcessor(useDirectCamera);
    if (!useDirectCamera) {
      // The processor imports the 2D texture on the converter's GL thread.
      processor.setInputGpuBufferSyncMode(SyncMode.MAYBE_SYNC_OR_FINISH);
      converter.setDoExplicitCpuSync(false);
    }
    processor.setAsynchronousErrorListener(error -> {
      if (!streamPreview || !isGraphThrottled(error)) reportError(error);
    });
    processor.addVideoStreams(egl.getNativeContext(), remoteInput == null ? INPUT : null,
        directPreview ? null : OUTPUT);
    previewOutput = directPreview
        ? processor.getGraph().createSurfaceOutput(SURFACE)
        : processor.getVideoSurfaceOutput();
    previewOutput.setFlipY(true);
    if (remoteInput != null) {
      processor.addPacketCallback(H264_KEYFRAME_REQUEST, packet -> remoteInput.requestKeyframe());
    }
    if (streamPreview) {
      processor.addPacketCallback(H264_OUTPUT, packet -> {
        EncodedPacketOutput output = videoOutput;
        if (output != null && output.packet(packet)) {
          mainExecutor.execute(() -> {
            if (!stopped && videoOutput == output) setVideoControl(2);
          });
        }
      });
    }
    if (frameStatsEnabled || sharedVisionEnabled) {
      processor.addPacketCallback(RESULTS, packet -> {
        if (frameStatsEnabled) {
          traceResult("DG vision result ", packet);
          recordFrame(false);
        }
        if (sharedVisionEnabled) {
          List<Detection> detections = PacketGetter.getProtoVector(packet, Detection.parser());
          synchronized (this) {
            latestDetections = detections.size();
          }
          if (frameStatsEnabled) {
            long tracked = detections.stream().filter(detection -> !detection.getTrackId().isEmpty())
                .count();
            Log.i(TAG, "Shared detections ts=" + packet.getTimestamp()
                + " count=" + detections.size() + " tracked=" + tracked);
          }
        }
      });
    }
    if (frameStatsEnabled && directPreview) {
      processor.addPacketCallback(OUTPUT, packet -> {
        if (PacketGetter.getBool(packet)) {
          recordFrame(true);
        }
      });
    }
    if (sharedVisionEnabled) {
      processor.addPacketCallback(OCR_RESULTS, this::onOcrResult);
      processor.addPacketCallback(SEGMENTATION_RESULTS, this::onSegmentationResult);
    }
    processor.addPacketCallback(directPreview ? FIRST_PREVIEW : OUTPUT, packet -> {
      if (!directPreview && frameStatsEnabled) {
        recordFrame(true);
      }
      if (receivedFrame.compareAndSet(false, true)) {
        long timestamp = packet.getTimestamp();
        mainExecutor.execute(() -> {
          if (!stopped) {
            mainHandler.removeCallbacks(startupDeadline);
            graphPhase = "streaming";
            Log.i(TAG, "First preview frame, timestampUs=" + timestamp);
            onFirstFrame.run();
          }
        });
      }
    });

    if (converter != null) converter.setConsumer(processor);
  }

  private void onGraphPrepared(Throwable error) {
    if (stopped || error != null) {
      completeStartup(error);
      return;
    }
    cancellableGraph = processor.getGraph();
    runStartupPhase("DG graph preheat", () -> {
      if (!outputSurface.isValid()) {
        throw new IllegalStateException("The preview Surface was destroyed during setup");
      }
      graphPhase = "attaching the preview surface";
      previewOutput.setSurface(outputSurface);
      previewAttached = true;
      if (stopped) {
        previewOutput.stopRendering();
        return;
      }
      graphPhase = "starting the graph";
      if (streamPreview || remoteInput != null) {
        processor.getGraph().setGraphInputStreamBlockingMode(false);
      }
      processor.preheat();
    }, this::completeStartup);
  }

  private void completeStartup(Throwable error) {
    preparing = false;
    ListenableFuture<ProcessCameraProvider> providerFuture = cameraProviderFuture;
    cameraProviderFuture = null;
    if (stopped) {
      releaseIfIdle();
      return;
    }
    if (error != null) {
      onError.accept(error);
      return;
    }
    if (remoteInput != null) {
      graphPhase = "waiting for the external video source";
      mainHandler.removeCallbacks(startupDeadline);
      try {
        remoteInput.start(processor.getGraph(), size -> mainExecutor.execute(() -> {
          if (!stopped) onPreviewFrameSize.accept(size);
        }), this::reportError);
      } catch (RuntimeException | LinkageError failure) {
        onError.accept(failure);
      }
      return;
    }
    graphPhase = "waiting for the CameraX provider";
    try {
      providerFuture.addListener(() -> bindCamera(providerFuture), mainExecutor);
    } catch (RuntimeException | LinkageError failure) {
      onError.accept(failure);
    }
  }

  private void onStartupTimeout() {
    if (!stopped) {
      onError.accept(new IllegalStateException("Camera startup timed out while " + graphPhase));
    }
  }

  private void addVideoCodecGraph(CalculatorGraphConfig.Builder graph) throws IOException {
    if (streamPreview) {
      CalculatorGraphConfig send = CalculatorGraphConfig.parseFrom(
          AndroidAssetUtil.getAssetBytes(owner.getAssets(), SEND_GRAPH));
      graph.addInputStream(H264_CONTROL).addOutputStream(H264_OUTPUT).addAllNode(send.getNodeList());
    } else if (remoteInput != null) {
      CalculatorGraphConfig receive = CalculatorGraphConfig.parseFrom(
          AndroidAssetUtil.getAssetBytes(owner.getAssets(), RECEIVE_GRAPH));
      graph.clearInputStream().addAllInputStream(receive.getInputStreamList())
          .addOutputStream(H264_KEYFRAME_REQUEST)
          .addAllNode(receive.getNodeList());
    }
  }

  private FrameProcessor createProcessor(boolean useDirectCamera) {
    try {
      ExtensionRegistryLite registry = ExtensionRegistryLite.newInstance();
      registry.add(FlowLimiterCalculatorOptions.ext);
      registry.add(DataGraphVisionOptions.ext);
      registry.add(DetectionLabelIdToTextCalculatorOptions.ext);
      registry.add(GlContextOptions.ext);
      registry.add(StreamingTilesToTensorBatchCalculatorOptions.ext);
      registry.add(YoloTensorsToDetectionsCalculatorOptions.ext);
      CalculatorGraphConfig.Builder graph = CalculatorGraphConfig.parseFrom(
          AndroidAssetUtil.getAssetBytes(owner.getAssets(), GRAPH), registry).toBuilder();
      List<String> assets = Arrays.asList(owner.getAssets().list(""));
      CameraVisionPreset preset = CameraVisionPreset.select(owner.getIntent(), assets);
      DataGraphVisionOptions.Builder vision = DataGraphVisionOptions.newBuilder().setGpuInput(true);
      LiteRt backend = null;
      if (preset.model != null) {
        backend = configureDetector(preset);
        vision.setInference(InferenceCalculatorOptions.newBuilder().setModelPath(preset.model)
            .setDelegate(Delegate.newBuilder().setLitert(backend)));
      }
      boolean hasGpu = backend != null && backend.hasGpu();
      int testFenceTimeoutAfter = backend != null && backend.hasNpu()
          ? owner.getIntent().getIntExtra(TEST_NPU_FENCE_TIMEOUT, 0) : 0;
      boolean keepLatestGpuFrames = hasGpu && !backend.hasNpu() && useDirectCamera && preset.tracks
          && owner.getIntent().getBooleanExtra("gpu_keep_latest", true);
      ActivityManager memory = owner.getSystemService(ActivityManager.class);
      int defaultGpuFrames = keepLatestGpuFrames && memory != null && !memory.isLowRamDevice()
          ? 3 : 1;
      int requestedGpuFrames = owner.getIntent().getIntExtra("gpu_max_in_flight", defaultGpuFrames);
      int gpuFramesInFlight = hasGpu
          && requestedGpuFrames >= 2 && requestedGpuFrames <= 3 ? requestedGpuFrames : 1;
      boolean preferHighPriority = hasGpu && useDirectCamera
          && owner.getIntent().getBooleanExtra("gpu_preview_priority", true);
      if (directPreview) {
        int detectorFramesInFlight = backend != null && backend.hasNpu() ? 2 : gpuFramesInFlight;
        configureDirectPreview(graph, detectorFramesInFlight, useDirectCamera, preferHighPriority);
      }
      addVideoCodecGraph(graph);

      boolean bound = false;
      for (int i = 0; i < graph.getNodeCount(); i++) {
        CalculatorGraphConfig.Node node = graph.getNode(i);
        if ("vision".equals(node.getName())) {
          CalculatorGraphConfig.Node.Builder instance = node.toBuilder().setCalculator(preset.subgraph)
              .setOptions(CalculatorOptions.newBuilder()
                  .setExtension(DataGraphVisionOptions.ext, vision.build()));
          if (!preset.tracks) {
            int resultStream = node.getOutputStreamList().indexOf("TRACKS:" + RESULTS);
            instance.setOutputStream(resultStream, "DETECTIONS:" + RESULTS);
          }
          graph.setNode(i, instance);
          bound = true;
        } else if (preset.model != null
            && "DetectionLabelIdToTextCalculator".equals(node.getCalculator())) {
          graph.setNode(i, node.toBuilder().setOptions(CalculatorOptions.newBuilder()
              .setExtension(DetectionLabelIdToTextCalculatorOptions.ext,
                  DetectionLabelIdToTextCalculatorOptions.newBuilder()
                      .setLabelMapPath("detector_labels.txt").build())));
        }
      }
      if (!bound) {
        throw new IllegalStateException("The vision node is missing from the camera graph.");
      }
      Log.i(TAG, "Vision preset: " + preset.subgraph);
      CalculatorGraphConfig config = graph.build();
      boolean stagePreparedFrames = keepLatestGpuFrames && gpuFramesInFlight > 1;
      boolean usePerformanceCores = keepLatestGpuFrames
          && owner.getIntent().getBooleanExtra("gpu_inference_affinity", false);
      boolean poolGpuBuffers = hasGpu && (memory == null || !memory.isLowRamDevice());
      // The decoder chooses this lane only for actual GPU outputs, including a
      // fallback from NPU. Shared NPU outputs use the CPU-readable view.
      boolean useSharedReadback = hasGpu
          && owner.getIntent().getBooleanExtra("gpu_shared_yolo_readback", true);
      if (stagePreparedFrames || poolGpuBuffers || useSharedReadback || usePerformanceCores
          || testFenceTimeoutAfter > 0) {
        config = configureGpuPipeline(
            config, registry, gpuFramesInFlight, stagePreparedFrames, poolGpuBuffers,
            useSharedReadback, usePerformanceCores, testFenceTimeoutAfter > 0);
      }
      boolean hasSharedVisionAssets = assets.containsAll(Arrays.asList(
          "ppocr_det_nhwc.tflite", "ppocr_rec_nhwc.tflite", "ppocrv5_dict.txt",
          "selfie_segmentation_landscape.tflite"));
      sharedVisionEnabled = owner.getIntent().getBooleanExtra("shared_vision", hasSharedVisionAssets);
      if (sharedVisionEnabled) {
        if (!hasSharedVisionAssets) {
          throw new IllegalStateException("The APK is missing OCR or segmentation assets");
        }
        // Expand and tune the YOLO pipeline before adding the independent models.
        config = configureSharedVision(config, preferHighPriority);
      }
      FrameProcessor frameProcessor = new FrameProcessor(config);
      if (usePerformanceCores || testFenceTimeoutAfter > 0) {
        Map<String, Packet> sidePackets = new HashMap<>();
        try {
          if (usePerformanceCores) {
            String cores = owner.getIntent().getStringExtra("gpu_inference_cores");
            sidePackets.put(GPU_PERFORMANCE_CORES, frameProcessor.getPacketCreator().createString(
                cores == null ? "" : cores));
          }
          if (testFenceTimeoutAfter > 0) {
            sidePackets.put(TEST_NPU_FENCE_TIMEOUT,
                frameProcessor.getPacketCreator().createInt32(testFenceTimeoutAfter));
          }
          frameProcessor.setInputSidePackets(sidePackets);
        } finally {
          sidePackets.values().forEach(Packet::release);
        }
      }
      return frameProcessor;
    } catch (IOException error) {
      throw new IllegalStateException("Couldn't load the camera graph", error);
    }
  }

  private CalculatorGraphConfig configureSharedVision(
      CalculatorGraphConfig config, boolean preferHighPriority) {
    CalculatorGraphConfig.Builder graph = config.toBuilder();
    for (int i = 0; i < graph.getNodeCount(); i++) {
      CalculatorGraphConfig.Node node = graph.getNode(i);
      int frame = node.getOutputStreamList().indexOf("detect_frame");
      if ("FlowLimiterCalculator".equals(node.getCalculator()) && frame >= 0) {
        // On a frame shared with OCR and segmentation, the detector also uses
        // the retained buffer. Other detection frames keep the direct path.
        graph.setNode(i, node.toBuilder().setOutputStream(frame, "analysis_admitted_camera_frame"));
        graph.addNode(CalculatorGraphConfig.Node.newBuilder()
            .setCalculator("SharedAnalysisFrameCalculator")
            .addInputStream("analysis_admitted_camera_frame")
            .addOutputStream("DETECTION:detect_frame")
            .addOutputStream("AUXILIARY:shared_vision_frame")
            .setOptions(CalculatorOptions.newBuilder().setExtension(GlContextOptions.ext,
                GlContextOptions.newBuilder().setGlContextName("data_graph_shared_input")
                    .setPreferHighPriority(preferHighPriority).build())));
        graph.addNode(CalculatorGraphConfig.Node.newBuilder()
            .setCalculator("SampleCameraOcrSegmentation")
            .addInputStream("IMAGE_GPU:shared_vision_frame")
            .addOutputStream("TEXT:" + OCR_RESULTS)
            .addOutputStream("SEGMENTATION:" + SEGMENTATION_RESULTS));
        graph.addOutputStream(OCR_RESULTS).addOutputStream(SEGMENTATION_RESULTS);
        Log.i(TAG, "Shared analysis frame enabled for detection, OCR and segmentation");
        return graph.build();
      }
    }
    throw new IllegalStateException("The detection input limiter is missing from the camera graph");
  }

  private static void traceResult(String name, Packet packet) {
    if (Build.VERSION.SDK_INT >= 29 && Trace.isEnabled()) {
      Trace.beginSection(name + packet.getTimestamp());
      Trace.endSection();
    }
  }

  private void onOcrResult(Packet packet) {
    traceResult("DG ocr result ", packet);
    List<Detection> regions = PacketGetter.getProtoVector(packet, Detection.parser());
    synchronized (this) {
      String first = regions.isEmpty() ? "" : regions.get(0).getLabel(0);
      int end = first.offsetByCodePoints(0, Math.min(64, first.codePointCount(0, first.length())));
      ocrStatus = first.isEmpty() ? "OCR no text" : "OCR " + first.substring(0, end);
      publishVisionStatus();
    }
    if (frameStatsEnabled) {
      Log.i(TAG, "Shared OCR ts=" + packet.getTimestamp() + " regions=" + regions.size());
    }
  }

  private void onSegmentationResult(Packet packet) {
    traceResult("DG segmentation result ", packet);
    float[] scores = PacketGetter.getFloat32Vector(packet);
    synchronized (this) {
      segmentationStatus = "Foreground " + Math.round(scores[0] * 100) + "%";
      publishVisionStatus();
    }
    if (frameStatsEnabled) {
      Log.i(TAG, "Shared mask ts=" + packet.getTimestamp()
          + " foreground=" + scores[0] + " peak=" + scores[1]);
    }
  }

  // Both result callbacks can run on graph threads. Capture one status snapshot
  // under the same lock before handing it to the activity's UI executor.
  private void publishVisionStatus() {
    String status = "Objects " + latestDetections + " · " + segmentationStatus + "\n" + ocrStatus;
    mainExecutor.execute(() -> {
      if (!stopped && receivedFrame.get()) {
        onVisionStatus.accept(status);
      }
    });
  }

  private CalculatorGraphConfig configureGpuPipeline(
      CalculatorGraphConfig config, ExtensionRegistryLite registry, int detectorFramesInFlight,
      boolean stagePreparedFrames, boolean poolGpuBuffers, boolean useSharedReadback,
      boolean usePerformanceCores, boolean testFenceTimeout) {
    // The tiling and decoding calculators are inside the detector subgraph.
    CalculatorGraphConfig expanded = Graph.expandSubgraphs(config, registry);
    CalculatorGraphConfig.Builder graph = expanded.toBuilder();
    boolean useCompactOutput = owner.getIntent().getBooleanExtra("gpu_compact_yolo_output", true);
    boolean sharedReadbackConfigured = false;
    boolean inferenceConfigured = false;
    CalculatorGraphConfig.Node tiling = null;
    for (int i = 0; i < graph.getNodeCount(); i++) {
      CalculatorGraphConfig.Node node = graph.getNode(i);
      if ((usePerformanceCores || testFenceTimeout)
          && "InferenceCalculatorLiteRt".equals(node.getCalculator())) {
        CalculatorGraphConfig.Node.Builder inference = node.toBuilder();
        if (usePerformanceCores) {
          inference.addInputSidePacket("GPU_PERFORMANCE_CORES:" + GPU_PERFORMANCE_CORES);
        }
        if (testFenceTimeout) {
          inference.addInputSidePacket("TEST_NPU_INPUT_FENCE_TIMEOUT_AFTER:"
              + TEST_NPU_FENCE_TIMEOUT);
        }
        graph.setNode(i, inference);
        inferenceConfigured = true;
      }
      if ((stagePreparedFrames || poolGpuBuffers)
          && "StreamingTilesToTensorBatchCalculator".equals(node.getCalculator())) {
        CalculatorOptions.Builder options = node.getOptions().toBuilder();
        if (stagePreparedFrames) {
          options.setExtension(GlContextOptions.ext,
              GlContextOptions.newBuilder().setGlContextName("data_graph_tiles").build());
        }
        options.setExtension(StreamingTilesToTensorBatchCalculatorOptions.ext, options
            .getExtension(StreamingTilesToTensorBatchCalculatorOptions.ext).toBuilder()
            .setEnableGlBufferPool(poolGpuBuffers).build());
        graph.setNode(i, node.toBuilder().setOptions(options));
        tiling = node;
      } else if (useSharedReadback
          && "YoloTensorsToDetectionsCalculator".equals(node.getCalculator())) {
        CalculatorOptions.Builder options = node.getOptions().toBuilder()
            .setExtension(GlContextOptions.ext, GlContextOptions.newBuilder()
                .setGlContextName("data_graph_yolo_readback").build());
        options.setExtension(YoloTensorsToDetectionsCalculatorOptions.ext, options
            .getExtension(YoloTensorsToDetectionsCalculatorOptions.ext).toBuilder()
            .setGpuCompactOutput(useCompactOutput).build());
        graph.setNode(i, node.toBuilder().setOptions(options));
        sharedReadbackConfigured = true;
      }
    }
    if (stagePreparedFrames) {
      if (tiling == null) {
        throw new IllegalStateException("The camera graph is missing GPU tiling");
      }
      Log.i(TAG, "GPU tiling uses its own shared GL context");
      boolean releaseAtGpuCompletion = detectorFramesInFlight == 3
          && owner.getIntent().getBooleanExtra("gpu_late_latch", true);
      boolean pacePreparation = releaseAtGpuCompletion
          && owner.getIntent().getBooleanExtra("gpu_preparation_pacing", false);
      keepLatestPreparedFrame(graph, tiling, detectorFramesInFlight - 1, releaseAtGpuCompletion,
          pacePreparation);
    }
    if (useSharedReadback) {
      if (!sharedReadbackConfigured) {
        throw new IllegalStateException("The camera graph is missing YOLO decoding");
      }
      Log.i(TAG, "YOLO output uses its own shared GL readback context, compact="
          + useCompactOutput);
    }
    if (usePerformanceCores || testFenceTimeout) {
      if (!inferenceConfigured) {
        throw new IllegalStateException("The camera graph is missing LiteRT GPU inference");
      }
    }
    if (usePerformanceCores) {
      graph.addInputSidePacket(GPU_PERFORMANCE_CORES);
    }
    if (testFenceTimeout) {
      graph.addInputSidePacket(TEST_NPU_FENCE_TIMEOUT);
    }
    return graph.build();
  }

  private static int streamIndex(List<String> streams, String tag) {
    for (int i = 0; i < streams.size(); i++) {
      if (streams.get(i).startsWith(tag + ":")) {
        return i;
      }
    }
    throw new IllegalStateException("Missing stream " + tag);
  }

  private static String streamName(List<String> streams, String tag) {
    String stream = streams.get(streamIndex(streams, tag));
    return stream.substring(stream.lastIndexOf(':') + 1);
  }

  private void keepLatestPreparedFrame(
      CalculatorGraphConfig.Builder graph, CalculatorGraphConfig.Node tiling, int maxActiveFrames,
      boolean releaseAtGpuCompletion, boolean pacePreparation) {
    String admittedFrame = "gpu_preparation_admitted_frame";
    String preparedInfo = "gpu_prepared_batch_info";
    String preparedTensors = "gpu_prepared_tensors";
    String latestInfo = "gpu_latest_batch_info";
    String latestTensors = "gpu_latest_tensors";
    String latestSize = "gpu_latest_frame_size";
    String latestCells = "gpu_latest_cells";
    int adaptedNodes = 0;
    String frameSize = null;
    String cells = null;
    String inferenceOutput = null;
    String droppedInput = null;
    for (int i = 0; i < graph.getNodeCount(); i++) {
      CalculatorGraphConfig.Node node = graph.getNode(i);
      List<String> inputs = node.getInputStreamList();
      switch (node.getCalculator()) {
        case "FlowLimiterCalculator":
          if (node.getOutputStreamList().contains("detect_frame")) {
            CalculatorGraphConfig.Node.Builder detectorLimiter = node.toBuilder()
                .setInputStream(streamIndex(inputs, "FINISHED"), "FINISHED:" + preparedInfo);
            if (pacePreparation) {
              detectorLimiter.setInputStream(inputs.indexOf(INPUT), admittedFrame);
            }
            graph.setNode(i, detectorLimiter);
            adaptedNodes++;
          }
          break;
        case "InferenceCalculatorLiteRt":
          inferenceOutput = streamName(node.getOutputStreamList(), "TENSORS");
          droppedInput = streamName(node.getOutputStreamList(), "DROPPED");
          graph.setNode(i, node.toBuilder().setInputStream(streamIndex(inputs, "TENSORS"),
              "TENSORS:" + latestTensors));
          adaptedNodes++;
          break;
        case "RectToRenderDataCalculator":
          if (node.getOutputStreamList().contains("RENDER_DATA:cell_annotations")) {
            cells = streamName(inputs, "NORM_RECTS");
            graph.setNode(i, node.toBuilder().setInputStream(streamIndex(inputs, "NORM_RECTS"),
                "NORM_RECTS:" + latestCells));
            adaptedNodes++;
          }
          break;
        case "MergeTileBoxDetectionsAccumulatorCalculator":
          graph.setNode(i, node.toBuilder().setInputStream(streamIndex(inputs, "BATCH_INFO"),
              "BATCH_INFO:" + latestInfo));
          adaptedNodes++;
          break;
        case "BotsortTrackingCalculator":
          frameSize = streamName(inputs, "FRAME_SIZE");
          graph.setNode(i, node.toBuilder()
              .setInputStream(streamIndex(inputs, "FRAME_SIZE"), "FRAME_SIZE:" + latestSize));
          adaptedNodes++;
          break;
        case "LatestDetectionAnnotationsCalculator":
          // A dropped frame must not clear the last completed detection boxes.
          graph.setNode(i, node.toBuilder().setInputStream(streamIndex(inputs, "FRAME_SIZE"),
              "FRAME_SIZE:" + latestSize));
          adaptedNodes++;
          break;
        default:
          break;
      }
    }
    if (adaptedNodes != 6 || frameSize == null || cells == null
        || inferenceOutput == null || droppedInput == null) {
      throw new IllegalStateException("The camera graph is missing detector or preview streams");
    }
    List<String> tileOutputs = tiling.getOutputStreamList();
    graph.addNode(CalculatorGraphConfig.Node.newBuilder()
        .setCalculator("PreparedTileFrameCalculator")
        .addInputStream("TENSORS:" + streamName(tileOutputs, "TENSORS"))
        .addInputStream("BATCH_INFO:" + streamName(tileOutputs, "BATCH_INFO"))
        .addOutputStream("TENSORS:" + preparedTensors)
        .addOutputStream("BATCH_INFO:" + preparedInfo));
    String finished = RESULTS;
    if (releaseAtGpuCompletion) {
      // One frame can be decoded while the next uses the GPU. Select the
      // replacement only when GPU output and post-processing have room for it.
      finished = "gpu_pipeline_credit";
      maxActiveFrames = 1;
      graph.addNode(CalculatorGraphConfig.Node.newBuilder()
          .setCalculator("DetectionPipelineCreditCalculator")
          .addInputStream("GPU_OUTPUT:" + inferenceOutput)
          .addInputStream("DROPPED:" + droppedInput)
          .addInputStream("BATCH_INFO:" + latestInfo)
          .addInputStream("RESULT:" + RESULTS)
          .addOutputStream("FINISHED:" + finished));
      if (pacePreparation) {
        graph.addNode(CalculatorGraphConfig.Node.newBuilder()
            .setCalculator("DetectionPreparationGateCalculator")
            .addInputStream("FRAME:" + INPUT)
            .addInputStream("SELECTED:" + latestInfo)
            .addInputStream("FINISHED:" + finished)
            .addInputStreamInfo(InputStreamInfo.newBuilder().setTagIndex("SELECTED")
                .setBackEdge(true))
            .addInputStreamInfo(InputStreamInfo.newBuilder().setTagIndex("FINISHED")
                .setBackEdge(true))
            .addOutputStream("FRAME:" + admittedFrame));
        Log.i(TAG, "GPU detector paces tile preparation");
      }
    }
    // Reserve one replaceable slot for the latest prepared tensor.
    graph.addNode(CalculatorGraphConfig.Node.newBuilder()
        .setCalculator("FlowLimiterCalculator")
        .addAllInputStream(Arrays.asList(preparedInfo, preparedTensors, frameSize, cells,
            "FINISHED:" + finished))
        .addInputStreamInfo(InputStreamInfo.newBuilder().setTagIndex("FINISHED").setBackEdge(true))
        .addAllOutputStream(Arrays.asList(latestInfo, latestTensors, latestSize, latestCells))
        .setOptions(CalculatorOptions.newBuilder().setExtension(FlowLimiterCalculatorOptions.ext,
            FlowLimiterCalculatorOptions.newBuilder()
                .setMaxInFlight(maxActiveFrames).setMaxInQueue(1).build())));
    Log.i(TAG, "GPU detector keeps the latest prepared frame for the pending slot"
        + " (max_in_flight=" + maxActiveFrames + " max_in_queue=1, separate_post_processing="
        + releaseAtGpuCompletion + ")");
  }

  private LiteRt configureDetector(CameraVisionPreset preset) {
    String requested = owner.getIntent().getStringExtra("accelerator");
    LiteRt.Builder backends = LiteRt.newBuilder()
        .setSequentialFallback(true)
        .setCpu(LiteRt.Cpu.newBuilder().setNumThreads(2));
    if ("cpu".equals(requested)) {
      return backends.build();
    }
    LiteRt.Gpu.Builder gpu = LiteRt.Gpu.newBuilder()
        .setBackend(LiteRt.Gpu.Backend.OPENGL)
        .setEnableGlBufferPool(canPoolGpuBuffers());
    String gpuPrecision = owner.getIntent().getStringExtra("gpu_precision");
    if (gpuPrecision != null && !"default".equals(gpuPrecision)) {
      if ("fp16".equals(gpuPrecision)) {
        gpu.setPrecision(LiteRt.Gpu.Precision.FP16);
      } else if ("fp32".equals(gpuPrecision)) {
        gpu.setPrecision(LiteRt.Gpu.Precision.FP32);
      } else {
        throw new IllegalArgumentException("gpu_precision must be default, fp16 or fp32");
      }
    }
    Log.i(TAG, "LiteRT GPU precision request=" + gpu.getPrecision());
    File gpuCache = new File(owner.getCodeCacheDir(), "litert-opengl");
    if (owner.getIntent().getBooleanExtra("gpu_cache", true)
        && (gpuCache.isDirectory() || gpuCache.mkdirs())) {
      // Android clears code cache on app upgrades. Separate model variants and
      // system builds so the GPU driver can reload the right programs.
      gpu.setCacheOptions(LiteRt.Gpu.CacheOptions.newBuilder()
          .setSerializeProgramCache(true)
          .setSerializationDir(gpuCache.getAbsolutePath())
          .setModelCacheKey(preset.model + "-" + Integer.toHexString(Build.FINGERPRINT.hashCode())
              + (gpu.hasPrecision() ? "-" + gpuPrecision : "")));
    }
    backends.setGpu(gpu);
    if ("gpu".equals(requested)) {
      return backends.build();
    }

    boolean aot = preset.precompiledModel != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        && "SM8650".equalsIgnoreCase(Build.SOC_MODEL);
    String libraryDir = owner.getApplicationInfo().nativeLibraryDir;
    if (!new File(libraryDir, "libLiteRtDispatch_Qualcomm.so").isFile()
        || (!aot && !new File(libraryDir, "libLiteRtCompilerPlugin_Qualcomm.so").isFile())) {
      Log.i(TAG, "No matching Qualcomm NPU runtime or model. Trying GPU.");
      return backends.build();
    }
    try {
      Os.setenv("ADSP_LIBRARY_PATH", libraryDir + ";/vendor/dsp/cdsp;/vendor/lib/rfsa/adsp", true);
    } catch (ErrnoException error) {
      Log.w(TAG, "Couldn't configure the Qualcomm NPU runtime. Trying GPU.", error);
      return backends.build();
    }

    boolean profileQnn = owner.getIntent().getBooleanExtra("profile_qnn", false);
    LiteRt.Npu.Builder npu = LiteRt.Npu.newBuilder()
        .setProfileIo(owner.getIntent().getBooleanExtra("profile_io", false))
        .setDispatchLibraryPath(libraryDir)
        .setQualcomm(LiteRt.Npu.Qualcomm.newBuilder()
            .setHtpPerformanceMode(LiteRt.Npu.Qualcomm.HtpPerformanceMode.BALANCED)
            .setLogLevel(profileQnn ? LiteRt.Npu.Qualcomm.LogLevel.LOG_LEVEL_INFO
                : LiteRt.Npu.Qualcomm.LogLevel.LOG_LEVEL_ERROR));
    if (aot) {
      npu.setPrecompiledModelPath(preset.precompiledModel);
    } else {
      npu.setCompilerPluginLibraryPath(libraryDir);
      File cacheDir = new File(owner.getCodeCacheDir(), "litert-npu");
      if (cacheDir.isDirectory() || cacheDir.mkdirs()) {
        npu.setCompilerCacheDir(cacheDir.getAbsolutePath());
      } else {
        Log.w(TAG, "Could not create LiteRT compiler cache directory");
      }
    }
    return backends.setNpu(npu)
        .setZeroCopyNpuIo(!owner.getIntent().getBooleanExtra("copy_detector_io", false))
        .build();
  }

  private void configureDirectPreview(
      CalculatorGraphConfig.Builder graph, int detectorFramesInFlight, boolean useDirectCamera,
      boolean preferHighPriority) {
    int annotationsIndex = -1;
    for (int i = 0; i < graph.getNodeCount(); i++) {
      CalculatorGraphConfig.Node node = graph.getNode(i);
      if (node.getCalculator().equals("FlowLimiterCalculator")) {
        if (useDirectCamera && node.getOutputStreamList().contains("detect_frame")) {
          // The queued input would hold the sole latched frame and stall preview.
          FlowLimiterCalculatorOptions limiter = node.getOptions()
              .getExtension(FlowLimiterCalculatorOptions.ext).toBuilder()
              .setMaxInQueue(0)
              .setMaxInFlight(detectorFramesInFlight)
              .build();
          Log.i(TAG, "Detection flow limiter max_in_flight=" + detectorFramesInFlight
              + " max_in_queue=0");
          graph.setNode(i, node.toBuilder().setOptions(node.getOptions().toBuilder()
              .setExtension(FlowLimiterCalculatorOptions.ext, limiter)));
        } else if ((useDirectCamera || streamPreview) && node.getOutputStreamList().contains("preview_frame")) {
          FlowLimiterCalculatorOptions limiter = node.getOptions()
              .getExtension(FlowLimiterCalculatorOptions.ext).toBuilder().setMaxInQueue(0).build();
          CalculatorGraphConfig.Node.Builder previewLimiter = node.toBuilder()
              .setOptions(node.getOptions().toBuilder().setExtension(FlowLimiterCalculatorOptions.ext, limiter));
          if (streamPreview) {
            int finished = node.getInputStreamList().indexOf("FINISHED:" + OUTPUT);
            previewLimiter.setInputStream(finished, "FINISHED:" + COMPOSED);
          }
          graph.setNode(i, previewLimiter);
        }
      }
      if (node.getCalculator().equals("LatestDetectionAnnotationsCalculator")) {
        annotationsIndex = i;
      } else if (node.getCalculator().equals("AnnotationOverlayCalculator")) {
        if (annotationsIndex < 0) {
          throw new IllegalStateException("LatestDetectionAnnotationsCalculator is missing");
        }
        // Give the preview its own GL executor and prioritize its GPU work
        // when the detector shares the device.
        GlContextOptions previewContext = GlContextOptions.newBuilder()
            .setGlContextName("data_graph_preview")
            .setPreferHighPriority(preferHighPriority)
            .build();
        GlContextOptions drawContext = streamPreview
            ? previewContext.toBuilder().setGlContextName("data_graph_composition").build()
            : previewContext;
        graph.addInputSidePacket(SURFACE);
        graph.addOutputStream(FIRST_PREVIEW);
        graph.addNode(CalculatorGraphConfig.Node.newBuilder()
            .setCalculator("PreviewAnnotationStoreCalculator")
            .addOutputSidePacket("ANNOTATIONS:surface_annotations"));
        graph.setNode(annotationsIndex, graph.getNode(annotationsIndex).toBuilder()
            .clearInputStream()
            .addInputStream("FRAME_SIZE:frame_size")
            .addInputStream("CELLS:cell_annotations")
            .addInputStream("TRACKS:track_annotations")
            .clearInputStreamHandler()
            .clearOutputStream()
            .addInputSidePacket("ANNOTATIONS:surface_annotations"));
        graph.setNode(i, node.toBuilder()
            .setCalculator("TiledPreviewSurfaceCalculator")
            .setOptions(CalculatorOptions.newBuilder()
                .setExtension(GlContextOptions.ext, drawContext))
            .clearInputStream()
            .addInputStream("PREVIEW:preview_frame")
            .addInputSidePacket("SURFACE:" + SURFACE)
            .addInputSidePacket("ANNOTATIONS:surface_annotations")
            .clearOutputStream()
            .addOutputStream(streamPreview ? "COMPOSED:" + COMPOSED : "READY:preview_ready"));
        if (streamPreview) {
          // A blocked window must never retain the camera texture or encoder credit.
          graph.addNode(CalculatorGraphConfig.Node.newBuilder()
              .setCalculator("FlowLimiterCalculator")
              .addInputStream(COMPOSED)
              .addInputStream("FINISHED:" + OUTPUT)
              .addInputStreamInfo(InputStreamInfo.newBuilder()
                  .setTagIndex("FINISHED").setBackEdge(true))
              .addOutputStream("composed_preview")
              .setOptions(CalculatorOptions.newBuilder().setExtension(FlowLimiterCalculatorOptions.ext,
                  FlowLimiterCalculatorOptions.newBuilder().setMaxInFlight(1).setMaxInQueue(0).build())));
        }
        graph.addNode(CalculatorGraphConfig.Node.newBuilder()
            .setCalculator("TiledPreviewPresentCalculator")
            .setOptions(CalculatorOptions.newBuilder()
                .setExtension(GlContextOptions.ext, previewContext))
            .addInputStream(streamPreview ? "COMPOSED:composed_preview" : "READY:preview_ready")
            .addInputSidePacket("SURFACE:" + SURFACE)
            .addOutputStream("PRESENTED:" + OUTPUT)
            .addOutputStream("FIRST_PREVIEW:" + FIRST_PREVIEW));
        return;
      }
    }
    throw new IllegalStateException("AnnotationOverlayCalculator is missing from the graph.");
  }

  private void recordFrame(boolean preview) {
    final double seconds;
    final int previews;
    final int detections;
    synchronized (this) {
      long now = System.nanoTime();
      if (frameStatsStartedNs == 0) {
        frameStatsStartedNs = now;
      }
      if (preview) {
        previewFrames++;
      } else {
        detectionFrames++;
      }
      seconds = (now - frameStatsStartedNs) / 1_000_000_000.0;
      if (seconds < 5) {
        return;
      }
      previews = previewFrames;
      detections = detectionFrames;
      frameStatsStartedNs = now;
      previewFrames = 0;
      detectionFrames = 0;
    }
    Log.i(TAG, String.format(Locale.ROOT, "Graph FPS preview=%.1f detection=%.1f",
        previews / seconds, detections / seconds));
  }

  private boolean canPoolGpuBuffers() {
    ActivityManager memory = owner.getSystemService(ActivityManager.class);
    return memory == null || !memory.isLowRamDevice();
  }

  private void bindCamera(ListenableFuture<ProcessCameraProvider> providerFuture) {
    if (stopped) {
      return;
    }
    try {
      graphPhase = "binding CameraX";
      cameraProvider = providerFuture.get();
      cameraPreview = new Preview.Builder().setTargetRotation(targetRotation).build();
      cameraPreview.setSurfaceProvider(mainExecutor, this::provideCameraSurface);
      CameraSelector camera = cameraProvider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)
          ? CameraSelector.DEFAULT_BACK_CAMERA
          : CameraSelector.DEFAULT_FRONT_CAMERA;
      cameraProvider.bindToLifecycle(owner, camera, cameraPreview);
      graphPhase = "waiting for the first preview frame";
    } catch (InterruptedException error) {
      Thread.currentThread().interrupt();
      reportError(error);
    } catch (ExecutionException | RuntimeException | LinkageError
        | CameraInfoUnavailableException error) {
      reportError(error);
    }
  }

  void setTargetRotation(int rotation) {
    if (targetRotation == rotation) {
      return;
    }
    targetRotation = rotation;
    if (cameraPreview != null) {
      cameraPreview.setTargetRotation(rotation);
    }
  }

  private void provideCameraSurface(SurfaceRequest request) {
    if (stopped) {
      request.willNotProvideSurface();
      return;
    }

    SurfaceTexture texture = converter.getSurfaceTexture();
    Size size = request.getResolution();
    texture.setDefaultBufferSize(size.getWidth(), size.getHeight());
    request.setTransformationInfoListener(mainExecutor, transform -> {
      if (stopped) {
        return;
      }
      int sensorToDisplayRotation = transform.getRotationDegrees();
      boolean swap = sensorToDisplayRotation % 180 != 0;
      Size frameSize = new Size(
          swap ? size.getHeight() : size.getWidth(),
          swap ? size.getWidth() : size.getHeight());
      // CameraX writes the sensor orientation into this SurfaceTexture's matrix.
      converter.setRotationAndDestinationSize(
          targetRotation, frameSize.getWidth(), frameSize.getHeight());
      onPreviewFrameSize.accept(frameSize);
    });
    Surface surface = new Surface(texture);
    cameraSurfaces++;
    request.provideSurface(surface, mainExecutor, result -> {
      surface.release();
      cameraSurfaces--;
      if (stopped) {
        releaseIfIdle();
      } else if (result.getResultCode() != SurfaceRequest.Result.RESULT_SURFACE_USED_SUCCESSFULLY
          && result.getResultCode() != SurfaceRequest.Result.RESULT_REQUEST_CANCELLED) {
        reportError(new IllegalStateException("CameraX surface result " + result.getResultCode()));
      }
    });
  }

  private void reportError(Throwable error) {
    if (stopped) {
      return;
    }
    mainExecutor.execute(() -> {
      if (!stopped) {
        onError.accept(error);
      }
    });
  }

  void startVideoOutput(EncodedOutput output) {
    startEncodedPackets(packet -> output.packet(H264GraphCodec.bytes(packet), packet.getTimestamp()));
  }

  void startEncodedPackets(EncodedPacketOutput output) {
    if (!streamPreview || stopped || !receivedFrame.get()) {
      throw new IllegalStateException("Wait for the composed preview before starting WebRTC");
    }
    videoOutput = output;
    setVideoControl(1);
  }

  void requestVideoKeyframe() {
    if (!stopped && videoOutput != null) setVideoControl(2);
  }

  private void setVideoControl(int command) {
    // Start and Stop take precedence over a pending sync-frame request.
    if (command == 2 && (pendingVideoControl == 0 || pendingVideoControl == 1)) return;
    pendingVideoControl = command;
    flushVideoControl();
  }

  private void flushVideoControl() {
    mainHandler.removeCallbacks(retryVideoControl);
    if (stopped || pendingVideoControl < 0) return;
    videoControlTimestamp = Math.max(System.nanoTime() / 1_000, videoControlTimestamp + 1);
    try {
      H264GraphCodec.control(processor.getGraph(), H264_CONTROL, pendingVideoControl,
          videoControlTimestamp);
      pendingVideoControl = -1;
    } catch (MediaPipeException rejected) {
      if (!isGraphThrottled(rejected)) {
        pendingVideoControl = -1;
        reportError(rejected);
        return;
      }
      mainHandler.postDelayed(retryVideoControl, 16);
    }
  }

  private static boolean isGraphThrottled(Throwable error) {
    return error instanceof MediaPipeException
        && ((MediaPipeException) error).getStatusCode() == MediaPipeException.StatusCode.UNAVAILABLE
        && ((MediaPipeException) error).getStatusMessage().contains("Graph is throttled");
  }

  void stopVideoOutput() {
    if (videoOutput != null) {
      videoOutput = null;
      if (!stopped) setVideoControl(0);
    }
  }

  // CameraX owns the input Surface until its release callback on the main thread.
  void stop() {
    if (stopped) {
      return;
    }
    stopped = true;
    mainHandler.removeCallbacks(retryVideoControl);
    stopVideoOutput();
    if (remoteInput != null) remoteInput.close();
    mainHandler.removeCallbacks(startupDeadline);
    mainHandler.postDelayed(closeDeadline, CLOSE_TIMEOUT_MS);
    if (cancellableGraph != null) {
      mainHandler.postDelayed(cancelDeadline, CANCEL_DELAY_MS);
    }
    Trace.beginSection("DG camera stop");
    try {
      if (previewAttached) {
        previewOutput.stopRendering();
      }
    } finally {
      try {
        if (cameraProvider != null && cameraPreview != null) {
          cameraProvider.unbind(cameraPreview);
        }
      } finally {
        releaseIfIdle();
        Trace.endSection();
      }
    }
  }

  private void cancelGraph() {
    Graph graph = cancellableGraph;
    CANCELLATION.execute(() -> {
      try {
        Log.w(TAG, "Requesting MediaPipe cancellation while " + graphPhase);
        graph.cancelGraph();
      } catch (IllegalStateException alreadyClosed) {
        Log.d(TAG, "Graph teardown finished before cancellation");
      } catch (RuntimeException | LinkageError failure) {
        Log.e(TAG, "Couldn't cancel the MediaPipe graph", failure);
      }
    });
  }

  private void onCloseTimeout() {
    closeTimedOut = true;
    String phase = cameraSurfaces == 0 ? graphPhase : "waiting for CameraX to return its surface";
    Log.e(TAG, "Camera session still closing after " + CLOSE_TIMEOUT_MS + " ms while " + phase);
    onCloseTimedOut.accept(this);
  }

  boolean hasCloseTimedOut() {
    return closeTimedOut;
  }

  private void releaseIfIdle() {
    if (preparing || cameraSurfaces != 0 || releaseScheduled) {
      return;
    }
    releaseScheduled = true;
    LIFECYCLE.execute(() -> {
      Trace.beginSection("DG session drain");
      try {
        releaseGraph();
      } catch (RuntimeException | LinkageError error) {
        Log.e(TAG, "Couldn't release the MediaPipe session", error);
      } finally {
        Trace.endSection();
        mainExecutor.execute(() -> {
          mainHandler.removeCallbacks(cancelDeadline);
          mainHandler.removeCallbacks(closeDeadline);
          if (closeTimedOut) {
            Log.i(TAG, "Camera session closed after the cleanup timeout");
          }
          onClosed.accept(this);
        });
      }
    });
  }

  private void releaseGraph() {
    try {
      if (remoteInput != null) remoteInput.awaitClosed();
      graphPhase = "disconnecting the camera texture";
      if (converter != null) {
        converter.setConsumer(null);
      }
      if (previewAttached) {
        graphPhase = "detaching the preview surface";
        previewOutput.setSurface(null);
      }
    } finally {
      try {
        if (processor != null) {
          // Return outstanding camera frames before releasing their producer.
          graphPhase = "draining the graph";
          processor.close();
        }
      } finally {
        try {
          if (converter != null) {
            graphPhase = "closing the camera texture converter";
            converter.close();
          }
        } finally {
          if (egl != null) {
            graphPhase = "releasing the EGL context";
            egl.release();
          }
        }
      }
    }
  }
}
