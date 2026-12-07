# Data WebRTC Firebase

`data-webrtc-firebase` connects [Data WebRTC](../data-webrtc) peers using a Firebase
Realtime Database instance selected by the application. It exchanges SDP over
authenticated REST and listens for the peer's SDP with server-sent events (SSE).
Once connected, peers send video, audio and DataChannel messages over WebRTC.

## Connect your project

1. Enable Realtime Database and Firebase Authentication in the external project.
2. On that database, merge the `data_webrtc` rules from
   [database.rules.json](database.rules.json) into the project's existing rules.
   Keep the root and ancestor paths free of broad `.read` or `.write` grants, as
   inherited RTDB grants override restrictions at the room path.
3. Pass the database URL from the console and an `IdTokenProvider` for the signed-in
   Firebase user. The provider supplies a Firebase Auth ID token for that project.
   When `force_refresh` is true, refresh the token through the host's Auth client.

Android builds bundle public TLS trust roots for the Firebase HTTPS connection.

```rust,no_run
use data_webrtc::{IceConfig, RtcSession, SessionConfig};
use data_webrtc_firebase::{FirebaseSignaling, RoomId, TokenError};
use std::{error::Error, time::Duration};

fn client() -> Result<FirebaseSignaling, Box<dyn Error>> {
    let url = std::env::var("FIREBASE_DATABASE_URL")?;
    // Short-lived CLI example. A long-running host should refresh through its Auth SDK.
    let id_token = std::env::var("FIREBASE_ID_TOKEN")?;
    Ok(FirebaseSignaling::new(&url, move |_| {
        let id_token = id_token.clone();
        async move { Ok::<_, TokenError>(id_token) }
    })?)
}

async fn create_call(firebase: &FirebaseSignaling, own_uid: &str, peer_uid: &str)
    -> Result<RoomId, Box<dyn Error>>
{
    let id = RoomId::new_v4();
    firebase.create_room(id, own_uid, peer_uid).await?;
    Ok(id) // Send this ID to the invited peer using the application's invite flow.
}

async fn connect(firebase: &FirebaseSignaling, id: RoomId, answerer: bool, ice: IceConfig)
    -> Result<RtcSession, Box<dyn Error>>
{
    let session = RtcSession::with_config(SessionConfig {
        answerer,
        ..SessionConfig::data_only(ice)
    }).await?;
    let wait = Duration::from_secs(60);
    if answerer {
        firebase.negotiate_answerer(id, &session, wait).await?;
    } else {
        firebase.negotiate_offerer(id, &session, wait).await?;
    }
    Ok(session)
}
```

Use `SessionConfig` to enable video and audio tracks and pass your STUN/TURN
configuration through `IceConfig` for use across networks. Call `RtcSession::close()`
on the peers and `FirebaseSignaling::delete_room()` on either side when the call ends.
Use a fresh room ID for a new session. Deleting the RTDB record removes stored
signaling data. Session lifetime and cleanup after an application crash belong to the
host application.

## Realtime Database format

Path `/data_webrtc/v1/rooms/{roomId}` with a lowercase, hyphenated UUID. The root
contains the two Firebase Auth UIDs and the server creation time in Unix milliseconds.
`offer` and `answer` are absent until the corresponding peer publishes them.

```json
{
  "offererUid": "caller-firebase-uid",
  "answererUid": "callee-firebase-uid",
  "createdAt": 1796587200000,
  "offer": { "type": "offer", "sdp": "<complete SDP with a=candidate lines>" },
  "answer": { "type": "answer", "sdp": "<complete SDP with a=candidate lines>" }
}
```

- The caller creates the room with `createdAt: { ".sv": "timestamp" }` and shares
  its ID with the invited peer. Only the two UIDs can read or delete the room. Each
  role can write its own SDP, and the caller's offer must exist before the answer.
  A retry of the same SDP is accepted. A different SDP cannot replace it.
- Version 1 uses non-trickle ICE. For a browser or another WebRTC client, wait for
  local ICE gathering to complete, then write `localDescription.type` and
  `localDescription.sdp` together. Apply the other peer's entire description as the
  remote description. The Rust adapter accepts SDP up to 64 KiB.
- The listener retries transient HTTP/stream failures within its deadline and
  requests a fresh token after `auth_revoked`. A new listener receives the current
  SDP even when it was published before the listener connected.

References for the [Firebase REST authentication](https://firebase.google.com/docs/database/rest/auth),
[event stream](https://firebase.google.com/docs/database/rest/retrieve-data#section-rest-streaming),
and [rule inheritance](https://firebase.google.com/docs/database/security/core-syntax).

## Local verification

```sh
cargo test --locked
firebase emulators:exec --project demo-ddk-webrtc --only auth,database \
  'cargo test --locked --test emulator -- --ignored'
```

Run the commands from `data-webrtc-firebase/`. The integration test uses local Firebase
Auth and Realtime Database emulators, creates separate test identities, exercises the
rules, and exchanges DataChannel bytes and media RTP between two local peers.
