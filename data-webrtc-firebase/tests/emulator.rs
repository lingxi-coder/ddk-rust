use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use data_webrtc::{RtcSession, SessionConfig, VideoDirection, VideoSource};
use data_webrtc_firebase::{DescriptionKind, Error, FirebaseSignaling, RoomId};
use serde::Deserialize;
use serde_json::json;

const DATABASE: &str = "http://127.0.0.1:18442/?ns=demo-ddk-webrtc-default-rtdb";
const SIGN_UP: &str =
    "http://127.0.0.1:18441/identitytoolkit.googleapis.com/v1/accounts:signUp?key=demo-webrtc";
const WAIT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    local_id: String,
    id_token: String,
}

impl Identity {
    fn signaling(&self) -> FirebaseSignaling {
        let id_token = self.id_token.clone();
        FirebaseSignaling::new(DATABASE, move |_| {
            let token = id_token.clone();
            async move { Ok(token) }
        })
        .unwrap()
    }
}

async fn sign_in() -> Identity {
    reqwest::Client::new()
        .post(SIGN_UP)
        .timeout(WAIT)
        .json(&json!({ "returnSecureToken": true }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn video_peer(answerer: bool) -> RtcSession {
    RtcSession::with_config(SessionConfig {
        answerer,
        bind_addresses: vec!["127.0.0.1:0".to_owned()],
        video: true,
        video_direction: if answerer {
            VideoDirection::ReceiveOnly
        } else {
            VideoDirection::SendOnly
        },
        ..Default::default()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run against the local Firebase Auth and Realtime Database emulators"]
async fn room_rules_and_firebase_signaling_connect_real_media_peers() {
    let caller = sign_in().await;
    let invited = sign_in().await;
    let offerer = caller.signaling();
    let answerer = invited.signaling();
    let outsider = sign_in().await.signaling();
    let offerer_uid = caller.local_id;
    let answerer_uid = invited.local_id;
    let id = RoomId::new_v4();

    assert!(matches!(
        outsider.create_room(id, &offerer_uid, &answerer_uid).await,
        Err(Error::AccessDenied)
    ));
    offerer
        .create_room(id, &offerer_uid, &answerer_uid)
        .await
        .unwrap();
    assert!(
        offerer
            .create_room(id, &offerer_uid, &answerer_uid)
            .await
            .is_err()
    );
    assert!(matches!(outsider.room(id).await, Err(Error::AccessDenied)));
    assert!(matches!(
        outsider.wait_for_offer(id, WAIT).await,
        Err(Error::AccessDenied)
    ));
    assert!(matches!(
        outsider.delete_room(id).await,
        Err(Error::AccessDenied)
    ));
    assert!(matches!(
        answerer.publish_offer(id, "forbidden".into()).await,
        Err(Error::AccessDenied)
    ));
    assert!(matches!(
        answerer.publish_answer(id, "early".into()).await,
        Err(Error::AccessDenied)
    ));
    assert!(matches!(
        answerer
            .wait_for_offer(id, Duration::from_millis(150))
            .await,
        Err(Error::SignalingTimeout(DescriptionKind::Offer))
    ));

    let mut publishing_peer = video_peer(false).await;
    let mut viewing_peer = video_peer(true).await;
    tokio::try_join!(
        answerer.negotiate_answerer(id, &viewing_peer, WAIT),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            offerer.negotiate_offerer(id, &publishing_peer, WAIT).await
        }
    )
    .unwrap();

    let room = answerer.room(id).await.unwrap().unwrap();
    assert_eq!(room.offerer_uid, offerer_uid);
    assert_eq!(room.answerer_uid, answerer_uid);
    assert!(room.created_at > 0);
    let offer = room.offer.unwrap();
    let answer = room.answer.unwrap();
    assert_eq!(offer.kind, DescriptionKind::Offer);
    assert_eq!(answer.kind, DescriptionKind::Answer);
    assert!(offer.sdp.contains("a=candidate:") && answer.sdp.contains("a=candidate:"));
    assert!(answerer.wait_for_offer(id, WAIT).await.unwrap() == offer.sdp);
    offerer.publish_offer(id, offer.sdp.clone()).await.unwrap();
    assert!(matches!(
        offerer
            .publish_offer(id, format!("{}\r\n", offer.sdp))
            .await,
        Err(Error::AccessDenied)
    ));
    assert!(matches!(
        offerer.publish_answer(id, answer.sdp).await,
        Err(Error::AccessDenied)
    ));

    let payload = [0, 255, 1, 128];
    publishing_peer.send_bytes(&payload).await.unwrap();
    let message = tokio::time::timeout(WAIT, viewing_peer.receive())
        .await
        .unwrap()
        .unwrap();
    assert!(!message.is_string);
    assert_eq!(message.data.as_ref(), &payload);

    // One Opus silence packet and a 16x16 black VP8 keyframe.
    const OPUS: &[u8] = &[0xf8, 0xff, 0xfe];
    const VP8: &[u8] = &[
        0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x10, 0x00, 0x10, 0x00, 0x00, 0x47, 0x08, 0x85, 0x85,
        0x88, 0x99, 0x84, 0x88, 0x02, 0x02, 0x00, 0x0c, 0x0d, 0x60, 0x00, 0xfe, 0xff, 0xab, 0x50,
        0x80,
    ];
    viewing_peer.set_playback_suppressed(false).unwrap();
    viewing_peer.set_video_suppressed(false).unwrap();
    publishing_peer
        .send_opus(OPUS.to_vec(), Instant::now())
        .await
        .unwrap();
    publishing_peer
        .send_video(VideoSource::Camera, VP8.to_vec(), Duration::from_millis(33))
        .await
        .unwrap();
    tokio::time::timeout(WAIT, async {
        let mut audio = false;
        let mut video = false;
        while !(audio && video) {
            if let Some(packet) = viewing_peer.take_audio_packet().unwrap() {
                assert!(packet.as_ref().ends_with(OPUS));
                audio = true;
            }
            if let Some(packet) = viewing_peer.take_video_packet().unwrap() {
                assert!(packet.as_ref().ends_with(VP8));
                video = true;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();

    publishing_peer.close().await.unwrap();
    viewing_peer.close().await.unwrap();
    answerer.delete_room(id).await.unwrap();
    assert!(matches!(offerer.room(id).await, Err(Error::AccessDenied)));
}

#[tokio::test]
#[ignore = "run against the local Firebase Auth and Realtime Database emulators"]
async fn concurrent_create_keeps_one_owner_and_an_unauthorized_token_is_refreshed() {
    let (first, second, invited) = tokio::join!(sign_in(), sign_in(), sign_in());
    let first_client = first.signaling();
    let second_client = second.signaling();
    let id = RoomId::new_v4();
    let (left, right) = tokio::join!(
        first_client.create_room(id, &first.local_id, &invited.local_id),
        second_client.create_room(id, &second.local_id, &invited.local_id)
    );
    let winner = match (left, right) {
        (Ok(()), Err(Error::AccessDenied)) => first.local_id,
        (Err(Error::AccessDenied), Ok(())) => second.local_id,
        other => panic!("expected exactly one successful create, got {other:?}"),
    };
    let refreshes = Arc::new(AtomicUsize::new(0));
    let invitee = FirebaseSignaling::new(DATABASE, {
        let refreshes = refreshes.clone();
        move |force_refresh| {
            let token = if force_refresh {
                refreshes.fetch_add(1, Ordering::Relaxed);
                invited.id_token.clone()
            } else {
                "invalid-test-token".into()
            };
            async move { Ok(token) }
        }
    })
    .unwrap();
    let room = invitee.room(id).await.unwrap().unwrap();
    assert_eq!(room.offerer_uid, winner);
    assert_eq!(room.answerer_uid, invited.local_id);
    assert_eq!(refreshes.load(Ordering::Relaxed), 1);
    invitee.delete_room(id).await.unwrap();
}
