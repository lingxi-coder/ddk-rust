// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import android.app.AlertDialog;
import android.graphics.Color;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.Log;
import android.util.Size;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import java.util.function.Supplier;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.lingxi.datagraph.mediapipe.H264GraphCodec;

/** The sample's foreground share controls. Room credentials live only in the call. */
final class WebRtcShare {
  private static final String TAG = "DataGraphWebRtc";
  private final ComponentActivity activity;
  private final Supplier<MediaPipeSurfaceNode> source;
  private final Supplier<Size> frameSize;
  private final Handler main = new Handler(Looper.getMainLooper());
  private final LinearLayout panel;
  private final Button toggle;
  private final TextView message;
  private final TextView room;
  private final Runnable poll = this::refresh;
  private AlertDialog settings;
  private long handle;
  private boolean encoderStarted;

  WebRtcShare(ComponentActivity activity, Supplier<MediaPipeSurfaceNode> source,
      Supplier<Size> frameSize) {
    this.activity = activity;
    this.source = source;
    this.frameSize = frameSize;
    int padding = Math.round(12 * activity.getResources().getDisplayMetrics().density);
    panel = new LinearLayout(activity);
    panel.setOrientation(LinearLayout.VERTICAL);
    panel.setPadding(padding, padding, padding, padding);
    panel.setBackgroundColor(0xb3000000);
    panel.setOnApplyWindowInsetsListener((view, insets) -> {
      int top = Build.VERSION.SDK_INT >= 30
          ? insets.getInsets(WindowInsets.Type.statusBars()).top : insets.getSystemWindowInsetTop();
      panel.setPadding(padding, padding + top, padding, padding);
      return insets;
    });
    toggle = new Button(activity);
    toggle.setText("Share with browser");
    toggle.setOnClickListener(v -> { if (handle == 0) configure(); else stop(); });
    panel.addView(toggle);
    message = label();
    message.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
    panel.addView(message);
    room = label();
    room.setTextIsSelectable(true);
    panel.addView(room);
  }

  View view() {
    return panel;
  }

  private TextView label() {
    TextView view = new TextView(activity);
    view.setTextColor(Color.WHITE);
    view.setVisibility(View.GONE);
    return view;
  }

  private void showMessage(String text) {
    if (text == null || text.trim().isEmpty()) text = "Sharing failed.";
    if (!text.contentEquals(message.getText())) {
      message.setText(text);
    }
    message.setVisibility(View.VISIBLE);
  }

  private void configure() {
    if (source.get() == null || frameSize.get() == null) {
      showMessage("Wait for the camera preview before sharing.");
      return;
    }
    LinearLayout form = new LinearLayout(activity);
    form.setOrientation(LinearLayout.VERTICAL);
    int inset = Math.round(20 * activity.getResources().getDisplayMetrics().density);
    form.setPadding(inset, 0, inset, inset);
    EditText url = input(form, "Firebase Database URL", InputType.TYPE_TEXT_VARIATION_URI);
    EditText offerer = input(form, "Android Firebase UID", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    EditText answerer = input(form, "Browser Firebase UID", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    EditText token = input(form, "Android Firebase ID token", InputType.TYPE_TEXT_VARIATION_PASSWORD);
    EditText ice = input(form, "ICE servers JSON (optional)", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    ScrollView scroll = new ScrollView(activity);
    scroll.addView(form);
    settings = new AlertDialog.Builder(activity)
        .setTitle("Share with browser")
        .setView(scroll)
        .setNegativeButton("Cancel", null)
        .setPositiveButton("Create room", null)
        .create();
    settings.setOnDismissListener(dialog -> settings = null);
    settings.show();
    settings.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
      try {
        String iceText = text(ice);
        JSONObject config = new JSONObject()
            .put("databaseUrl", text(url))
            .put("offererUid", text(offerer))
            .put("answererUid", text(answerer))
            .put("idToken", text(token))
            .put("iceServers", iceText.isEmpty() ? new JSONArray() : new JSONArray(iceText));
        handle = WebRtcNative.start(config.toString());
        settings.dismiss();
        toggle.setText("Stop sharing");
        refresh();
      } catch (JSONException invalidIce) {
        ice.setError("Use an array of ICE server objects.");
      } catch (UnsatisfiedLinkError missingFeature) {
        settings.dismiss();
        showMessage("Build the sample with DATA_GRAPH_ANDROID_WEBRTC=1.");
      } catch (RuntimeException error) {
        settings.dismiss();
        showMessage(error.getMessage());
      }
    });
  }

  private EditText input(LinearLayout form, String title, int variation) {
    EditText edit = new EditText(activity);
    edit.setId(View.generateViewId());
    edit.setSingleLine();
    edit.setInputType(InputType.TYPE_CLASS_TEXT | variation);
    if (Build.VERSION.SDK_INT >= 26) {
      edit.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
    }
    TextView label = new TextView(activity);
    label.setText(title);
    label.setLabelFor(edit.getId());
    form.addView(label);
    form.addView(edit);
    return edit;
  }

  private static String text(EditText input) {
    return input.getText().toString().trim();
  }

  private void refresh() {
    if (handle == 0) return;
    try {
      JSONObject update = new JSONObject(WebRtcNative.status(handle));
      String state = update.getString("state");
      String description = update.getString("message");
      if ("closed".equals(state) || "failed".equals(state)) {
        stop();
        showMessage(description);
        return;
      }
      if ("waiting".equals(state) || "live".equals(state)) {
        String roomText = update.getString("roomId");
        if (!roomText.contentEquals(room.getText())) room.setText(roomText);
        room.setVisibility(View.VISIBLE);
      }
      showMessage(description);
      if ("live".equals(state) && !encoderStarted) {
        MediaPipeSurfaceNode node = source.get();
        Size size = frameSize.get();
        if (node == null || size == null) {
          stop();
          return;
        }
        long call = handle;
        long[] sample = new long[5];
        node.startEncodedPackets(packet -> {
          H264GraphCodec.retainAccessUnit(packet, sample);
          return WebRtcNative.packet(call, sample[0], (int) sample[1], sample[2], sample[3],
              packet.getTimestamp(), sample[4] != 0);
        });
        encoderStarted = true;
      } else if (encoderStarted && WebRtcNative.takeKeyframeRequest(handle)) {
        MediaPipeSurfaceNode node = source.get();
        if (node != null) node.requestVideoKeyframe();
      }
      main.postDelayed(poll, 250);
    } catch (JSONException | RuntimeException error) {
      stop();
      showMessage(error.getMessage());
    }
  }

  void stop() {
    if (settings != null) settings.dismiss();
    main.removeCallbacks(poll);
    if (handle != 0) {
      WebRtcNative.stop(handle);
      handle = 0;
    }
    if (encoderStarted && source.get() != null) source.get().stopVideoOutput();
    encoderStarted = false;
    toggle.setText("Share with browser");
    message.setVisibility(View.GONE);
    room.setVisibility(View.GONE);
    room.setText("");
  }
}
