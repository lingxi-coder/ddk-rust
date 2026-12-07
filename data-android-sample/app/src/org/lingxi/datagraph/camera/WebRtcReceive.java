// SPDX-License-Identifier: Apache-2.0
package org.lingxi.datagraph.camera;

import android.app.AlertDialog;
import android.os.Build;
import android.text.InputType;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import java.util.function.Consumer;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Foreground controls for joining an external sender's Firebase signaling room. */
final class WebRtcReceive {
  private final ComponentActivity activity;
  private final Consumer<String> onJoin;
  private final LinearLayout panel;
  private final Button toggle;
  private AlertDialog dialog;
  private boolean joined;

  WebRtcReceive(ComponentActivity activity, Consumer<String> onJoin, Runnable onLeave) {
    this.activity = activity;
    this.onJoin = onJoin;
    panel = new LinearLayout(activity);
    panel.setOrientation(LinearLayout.VERTICAL);
    int padding = Math.round(12 * activity.getResources().getDisplayMetrics().density);
    panel.setPadding(padding, padding, padding, padding);
    panel.setBackgroundColor(0xb3000000);
    panel.setOnApplyWindowInsetsListener((view, insets) -> {
      int top = Build.VERSION.SDK_INT >= 30
          ? insets.getInsets(WindowInsets.Type.statusBars()).top : insets.getSystemWindowInsetTop();
      panel.setPadding(padding, padding + top, padding, padding);
      return insets;
    });
    toggle = new Button(activity);
    toggle.setText("Receive WebRTC");
    toggle.setOnClickListener(view -> { if (joined) onLeave.run(); else open(); });
    panel.addView(toggle);
  }

  View view() { return panel; }

  void reset() {
    if (dialog != null) dialog.dismiss();
    joined = false;
    toggle.setText("Receive WebRTC");
  }

  private void open() {
    LinearLayout form = new LinearLayout(activity);
    form.setOrientation(LinearLayout.VERTICAL);
    int inset = Math.round(20 * activity.getResources().getDisplayMetrics().density);
    form.setPadding(inset, 0, inset, inset);
    EditText database = field(form, "Firebase Database URL", InputType.TYPE_TEXT_VARIATION_URI);
    EditText room = field(form, "Room ID", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    EditText token = field(form, "Android Firebase ID token", InputType.TYPE_TEXT_VARIATION_PASSWORD);
    EditText ice = field(form, "ICE servers JSON (optional)", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    ScrollView scroll = new ScrollView(activity);
    scroll.addView(form);
    dialog = new AlertDialog.Builder(activity).setTitle("Receive WebRTC").setView(scroll)
        .setNegativeButton("Cancel", null).setPositiveButton("Join room", null).create();
    dialog.setOnDismissListener(value -> dialog = null);
    dialog.show();
    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
      String databaseUrl = text(database);
      String roomId = text(room);
      String idToken = text(token);
      if (databaseUrl.isEmpty()) { database.setError("Enter the sender's database URL."); return; }
      if (roomId.isEmpty()) { room.setError("Enter the room ID shown by the sender."); return; }
      if (idToken.isEmpty()) { token.setError("Enter the invited Android user's token."); return; }
      try {
        String iceText = text(ice);
        JSONObject config = new JSONObject().put("databaseUrl", databaseUrl).put("roomId", roomId)
            .put("idToken", idToken).put("iceServers", iceText.isEmpty() ? new JSONArray() : new JSONArray(iceText));
        dialog.dismiss();
        joined = true;
        toggle.setText("Leave room");
        onJoin.accept(config.toString());
      } catch (JSONException error) {
        ice.setError("Use an array of ICE server objects.");
      }
    });
  }

  private EditText field(LinearLayout form, String title, int variation) {
    EditText edit = new EditText(activity);
    edit.setId(View.generateViewId());
    edit.setSingleLine(true);
    edit.setInputType(InputType.TYPE_CLASS_TEXT | variation);
    if (Build.VERSION.SDK_INT >= 26) edit.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
    TextView label = new TextView(activity);
    label.setText(title);
    label.setLabelFor(edit.getId());
    form.addView(label);
    form.addView(edit);
    return edit;
  }

  private static String text(EditText input) { return input.getText().toString().trim(); }
}
