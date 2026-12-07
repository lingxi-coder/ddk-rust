# Android detection over WebRTC

The Android sample runs the existing CameraX and MediaPipe vision graph as a
Data Graph surface node. MediaPipe composites the latest detections, track
labels and tile boundaries into one GPU texture. The Android display consumes
that texture, and the [MediaPipe AVC output adapter](../../data-mediapipe/android)
renders it into a `MediaCodec` input Surface from a separate shared EGL
context. The encoder branch can keep one pending GPU frame, so it can discard
late frames without waiting for the network. JNI transfers compressed access
units to `data-webrtc` for H.264 RTP packetization and transmission.

The sample sends video. The browser uses its native WebRTC H.264 decoder.
[Firebase Realtime Database](../../data-webrtc-firebase) exchanges SDP and ICE
candidates under `/data_webrtc/v1/rooms/{roomId}`.

## Build and start Android

From the `ddk-rust` root, use the same Android SDK, NDK and MediaPipe checkout
as the [camera sample](../README.md). Optional YOLO26 model variables have the
same meaning as in that build.

```sh
DATA_GRAPH_ANDROID_WEBRTC=1 ./data-android-sample/build.sh
adb install -r data-android-sample/target/android/data-graph-camera-webrtc.apk
adb shell am start -n org.lingxi.datagraph.camera/.MainActivity --ez webrtc true
```

When building with YOLO26 models, use the `*-webrtc.apk` path printed by the
build. Grant camera access, wait for local detection, then choose **Share with
browser**. Enter the Firebase database URL, the Android user's UID and ID
token, and the browser user's UID. Copy the generated room ID.

## Open the viewer

```sh
python3 -m http.server 18764 --bind 127.0.0.1 --directory data-android-sample/browser
```

Open `http://127.0.0.1:18764/` in an H.264-capable browser. Enter the same
database URL, the room ID and the invited browser user's Firebase Auth ID
token. Select **Join room**. Use current tokens from the target project and
merge the [room rules](../../data-webrtc-firebase/database.rules.json) into
that database. Keep both devices online. If the network requires a relay,
enter the STUN/TURN server objects on each side, for example
`[{"urls":["turn:turn.example.org:3478?transport=udp"],"username":"viewer","credential":"issued-credential"}]`.
Stop sharing on Android to close the peer and remove the signaling room.

For local Firebase development, run the Auth and Realtime Database emulators
from `data-webrtc-firebase/` with `--project demo-ddk-webrtc`. Use
`http://127.0.0.1:18442/?ns=demo-ddk-webrtc-default-rtdb` in the viewer. On a
USB-connected development phone, `adb reverse tcp:18442 tcp:18442` forwards the
same loopback URL to the database emulator. Use ID tokens from two emulator Auth
users. WebRTC media still uses a peer-to-peer network path, so both endpoints
need a shared network or reachable ICE relay independently of the database.
