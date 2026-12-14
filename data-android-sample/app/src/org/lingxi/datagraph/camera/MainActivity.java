package org.lingxi.datagraph.camera;

import static android.view.ViewGroup.LayoutParams.MATCH_PARENT;
import static android.view.ViewGroup.LayoutParams.WRAP_CONTENT;

import android.Manifest;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.util.Size;
import android.view.Display;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.widget.Toast;
import androidx.activity.ComponentActivity;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission;

public final class MainActivity extends ComponentActivity implements SurfaceHolder.Callback {
  private static final String TAG = "DataGraphCamera";
  // CameraX and the lifecycle worker are process-wide, including across activity recreation.
  private static MediaPipeSurfaceNode activeSession;
  private static MainActivity waitingActivity;

  private FrameLayout container;
  private SurfaceView preview;
  private Size previewFrameSize;
  private TextView status;
  private MediaPipeSurfaceNode session;
  private WebRtcShare sharing;
  private WebRtcReceive receiving;
  private WebRtcVideoInput remoteInput;
  private long remoteVersion;
  private boolean remoteVideoVisible;
  private boolean resumed;
  private boolean surfaceReady;

  private final DisplayManager.DisplayListener displayListener =
      new DisplayManager.DisplayListener() {
        @Override
        public void onDisplayAdded(int displayId) {}

        @Override
        public void onDisplayRemoved(int displayId) {}

        @Override
        public void onDisplayChanged(int displayId) {
          Display display = preview.getDisplay();
          if (session != null && display != null && display.getDisplayId() == displayId) {
            session.setTargetRotation(display.getRotation());
          }
        }
      };

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

    container = new FrameLayout(this);
    container.setBackgroundColor(Color.BLACK);
    preview = new SurfaceView(this);
    preview.getHolder().addCallback(this);
    container.addView(
        preview, new FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT, Gravity.CENTER));
    container.addOnLayoutChangeListener((view, left, top, right, bottom,
        oldLeft, oldTop, oldRight, oldBottom) -> updatePreviewLayout());

    status = new TextView(this);
    status.setTextColor(Color.WHITE);
    status.setBackgroundColor(0xb3000000);
    status.setTextSize(14);
    int padding = Math.round(12 * getResources().getDisplayMetrics().density);
    status.setPadding(padding, padding, padding, padding);
    status.setText("Opening camera…");
    container.addView(
        status, new FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM));
    status.setOnApplyWindowInsetsListener(
        (view, insets) -> {
          int bottom = Build.VERSION.SDK_INT >= 30
              ? insets.getInsets(WindowInsets.Type.navigationBars()).bottom
              : insets.getSystemWindowInsetBottom();
          view.setPadding(padding, padding, padding, padding + bottom);
          return insets;
        });
    boolean receiveWebRtc = getIntent().getBooleanExtra("webrtc_receive", false);
    boolean sendWebRtc = getIntent().getBooleanExtra("webrtc", false);
    if ((receiveWebRtc || sendWebRtc) && !DataGraphNative.hasWebRtc()) {
      Toast.makeText(this, "Build the sample with DATA_GRAPH_ANDROID_WEBRTC=1.", Toast.LENGTH_LONG).show();
    } else if (receiveWebRtc) {
      receiving = new WebRtcReceive(this, this::joinRemote, this::leaveRemote);
      status.setText("Join a WebRTC room");
      container.addView(receiving.view(),
          new FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP));
    } else if (sendWebRtc) {
      sharing = new WebRtcShare(this, () -> session, () -> previewFrameSize);
      container.addView(sharing.view(),
          new FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP));
    }
    setContentView(container);

    ActivityResultLauncher<String> requestPermission =
        registerForActivityResult(
            new RequestPermission(),
            granted -> {
              if (granted) {
                startIfReady();
              } else {
                status.setText("Camera access is required. Enable it in Android Settings.");
              }
            });
    if (receiving == null
        && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
      requestPermission.launch(Manifest.permission.CAMERA);
    }
  }

  @Override
  protected void onResume() {
    super.onResume();
    resumed = true;
    getSystemService(DisplayManager.class).registerDisplayListener(displayListener, null);
    startIfReady();
  }

  @Override
  protected void onPause() {
    resumed = false;
    getSystemService(DisplayManager.class).unregisterDisplayListener(displayListener);
    stopSession();
    super.onPause();
  }

  @Override
  public void surfaceCreated(SurfaceHolder holder) {
    surfaceReady = true;
    startIfReady();
  }

  @Override
  public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}

  @Override
  public void surfaceDestroyed(SurfaceHolder holder) {
    surfaceReady = false;
    stopSession();
  }

  private void startIfReady() {
    Display display = preview.getDisplay();
    if (!resumed
        || !surfaceReady
        || session != null
        || display == null
        || !preview.getHolder().getSurface().isValid()
        || (receiving == null && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
        || (receiving != null && remoteInput == null)) {
      return;
    }
    if (activeSession != null) {
      waitingActivity = this;
      showWaitingForCamera(activeSession.hasCloseTimedOut());
      return;
    }
    status.setText("Starting object detection…");
    try {
      session = new MediaPipeSurfaceNode(
          this,
          preview.getHolder().getSurface(),
          display.getRotation(),
          sharing != null,
          remoteInput,
          this::setPreviewFrameSize,
          this::onFirstFrame,
          status::setText,
          this::showError,
          MainActivity::onSessionCloseTimedOut,
          MainActivity::onSessionClosed);
      activeSession = session;
      Log.i(TAG, "Data Graph surface: " + DataGraphNative.setRunning(session, true));
    } catch (RuntimeException | LinkageError error) {
      showError(error);
    }
  }

  private void joinRemote(String settings) {
    long version = ++remoteVersion;
    remoteVideoVisible = false;
    remoteInput = new WebRtcVideoInput(getApplicationContext(), settings, message -> runOnUiThread(() -> {
      if (remoteVersion == version && !remoteVideoVisible && !message.contentEquals(status.getText())) {
        status.setText(message);
      }
    }));
    startIfReady();
  }

  private void leaveRemote() {
    stopSession();
    status.setText("Join a WebRTC room");
  }

  private void onFirstFrame() {
    remoteVideoVisible = remoteInput != null;
    status.setText(remoteVideoVisible ? "Live remote object detection" : "Live object detection");
  }

  private void setPreviewFrameSize(Size size) {
    previewFrameSize = size;
    updatePreviewLayout();
  }

  private void updatePreviewLayout() {
    if (previewFrameSize == null || container.getWidth() == 0 || container.getHeight() == 0) {
      return;
    }
    double scale = Math.min((double) container.getWidth() / previewFrameSize.getWidth(),
        (double) container.getHeight() / previewFrameSize.getHeight());
    int width = (int) Math.round(previewFrameSize.getWidth() * scale);
    int height = (int) Math.round(previewFrameSize.getHeight() * scale);
    FrameLayout.LayoutParams layout = (FrameLayout.LayoutParams) preview.getLayoutParams();
    if (width != layout.width || height != layout.height) {
      layout.width = width;
      layout.height = height;
      preview.setLayoutParams(layout);
    }
  }

  private void showError(Throwable error) {
    Log.e(TAG, "Video pipeline failed", error);
    stopSession();
    status.setText(receiving == null ? "Camera pipeline failed. Reopen the app to retry."
        : "Remote video stopped. " + (error.getMessage() == null ? "Join a new room." : error.getMessage()));
  }

  private void stopSession() {
    if (sharing != null) {
      sharing.stop();
    }
    if (receiving != null) {
      receiving.reset();
      remoteVersion++;
      remoteVideoVisible = false;
      if (remoteInput != null) remoteInput.close();
      remoteInput = null;
    }
    if (waitingActivity == this) {
      waitingActivity = null;
    }
    MediaPipeSurfaceNode previous = session;
    session = null;
    if (previous == null) {
      return;
    }
    try {
      Log.i(TAG, "Data Graph surface: " + DataGraphNative.setRunning(previous, false));
    } catch (RuntimeException | LinkageError error) {
      Log.e(TAG, "Couldn't stop through Data Graph", error);
      previous.stop();
    }
  }

  private void showWaitingForCamera(boolean timedOut) {
    status.setText(timedOut
        ? "Camera resources are still closing. If this persists, force stop and reopen the app."
        : "Waiting for the previous camera session…");
  }

  private static void onSessionCloseTimedOut(MediaPipeSurfaceNode closing) {
    if (activeSession == closing && waitingActivity != null) {
      waitingActivity.showWaitingForCamera(true);
    }
  }

  private static void onSessionClosed(MediaPipeSurfaceNode closed) {
    if (activeSession == closed) {
      activeSession = null;
      MainActivity waiting = waitingActivity;
      waitingActivity = null;
      if (waiting != null) {
        waiting.startIfReady();
      }
    }
  }
}
