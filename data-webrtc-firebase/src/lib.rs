#![doc = include_str!("../README.md")]

mod rtdb;

use std::{error::Error as StdError, future::Future, time::Duration};

use async_trait::async_trait;
use data_webrtc::{AnswerOutcome, RtcSession};
use eventsource_stream::{EventStreamError, Eventsource};
use futures_util::StreamExt;
use reqwest::{Method, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use rtdb::{Database, REQUEST_TIMEOUT, check};

pub use uuid::Uuid as RoomId;

pub const MAX_SDP_BYTES: usize = 64 * 1024;

pub type TokenError = Box<dyn StdError + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// Supply the signed-in user's Firebase Auth ID token for the target project.
/// `force_refresh` is set if a request is unauthorized or a listener's token expires.
#[async_trait]
pub trait IdTokenProvider: Send + Sync + 'static {
    async fn id_token(&self, force_refresh: bool) -> std::result::Result<String, TokenError>;
}

#[async_trait]
impl<F, Fut> IdTokenProvider for F
where
    F: Fn(bool) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<String, TokenError>> + Send,
{
    async fn id_token(&self, force_refresh: bool) -> std::result::Result<String, TokenError> {
        self(force_refresh).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DescriptionKind {
    Offer,
    Answer,
}

impl DescriptionKind {
    fn key(self) -> &'static str {
        match self {
            Self::Offer => "offer",
            Self::Answer => "answer",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    #[serde(rename = "type")]
    pub kind: DescriptionKind,
    pub sdp: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Room {
    pub offerer_uid: String,
    pub answerer_uid: String,
    /// Firebase server time in milliseconds since the Unix epoch.
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer: Option<Description>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Description>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("expected a Firebase database HTTPS origin or a namespaced loopback emulator URL")]
    InvalidEndpoint,
    #[error("failed to obtain a Firebase Auth ID token")]
    TokenProvider(#[source] TokenError),
    #[error("the Firebase token provider returned an empty token or whitespace")]
    InvalidToken,
    #[error("Firebase denied access to the signaling room or record")]
    AccessDenied,
    #[error("Firebase returned HTTP {0}")]
    Http(StatusCode),
    #[error("Firebase request failed: {0}")]
    Request(#[source] reqwest::Error),
    #[error("unexpected Firebase signaling data: {0}")]
    Protocol(&'static str),
    #[error("SDP must contain between 1 and {MAX_SDP_BYTES} UTF-8 bytes")]
    InvalidSdpLength,
    #[error("timed out waiting for the Firebase {0:?}")]
    SignalingTimeout(DescriptionKind),
    #[error("timed out establishing the WebRTC connection")]
    PeerTimeout,
    #[error("WebRTC negotiation failed: {0}")]
    WebRtc(&'static str),
    #[cfg(target_os = "android")]
    #[error("could not configure Firebase TLS: {0}")]
    Tls(#[source] rustls::Error),
}

impl Error {
    fn request(error: reqwest::Error) -> Self {
        Self::Request(error.without_url())
    }

    fn retryable(&self) -> bool {
        match self {
            Self::Request(source) => !source.is_decode() && !source.is_builder(),
            Self::Http(status) => {
                matches!(
                    *status,
                    StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                ) || status.is_server_error()
            }
            _ => false,
        }
    }
}

/// Reusable client bound to one Firebase database and signed-in identity.
#[derive(Clone)]
pub struct FirebaseSignaling {
    database: Database,
}

impl FirebaseSignaling {
    pub fn new(database_url: &str, token_provider: impl IdTokenProvider) -> Result<Self> {
        Ok(Self {
            database: Database::new(database_url, token_provider)?,
        })
    }

    /// Create an empty room as `offerer_uid`, then share `id` with `answerer_uid`.
    /// Generate a fresh ID with [`RoomId::new_v4`] for every negotiation.
    pub async fn create_room(
        &self,
        id: RoomId,
        offerer_uid: &str,
        answerer_uid: &str,
    ) -> Result<()> {
        let url = self.database.url(id, None);
        let response = self
            .database
            .request(Method::PUT, &url, false, |request| {
                request.timeout(REQUEST_TIMEOUT).json(&json!({
                    "offererUid": offerer_uid,
                    "answererUid": answerer_uid,
                    "createdAt": {".sv": "timestamp"},
                }))
            })
            .await?;
        check(response)?;
        Ok(())
    }

    pub async fn room(&self, id: RoomId) -> Result<Option<Room>> {
        self.get(&self.database.url(id, None)).await
    }

    /// Remove an ended signaling room as either participant. Close the peer separately.
    pub async fn delete_room(&self, id: RoomId) -> Result<()> {
        let url = self.database.url(id, None);
        let response = self
            .database
            .request(Method::DELETE, &url, false, |request| {
                request.timeout(REQUEST_TIMEOUT)
            })
            .await?;
        check(response)?;
        Ok(())
    }

    pub async fn publish_offer(&self, id: RoomId, sdp: String) -> Result<()> {
        self.publish(id, DescriptionKind::Offer, sdp).await
    }

    pub async fn publish_answer(&self, id: RoomId, sdp: String) -> Result<()> {
        self.publish(id, DescriptionKind::Answer, sdp).await
    }

    pub async fn wait_for_offer(&self, id: RoomId, wait: Duration) -> Result<String> {
        self.wait_for_description(id, DescriptionKind::Offer, wait)
            .await
    }

    pub async fn wait_for_answer(&self, id: RoomId, wait: Duration) -> Result<String> {
        self.wait_for_description(id, DescriptionKind::Answer, wait)
            .await
    }

    /// Publish the local SDP offer and apply the answer. `wait` bounds the Firebase listener.
    pub async fn negotiate_offerer(
        &self,
        id: RoomId,
        session: &RtcSession,
        wait: Duration,
    ) -> Result<()> {
        self.publish_offer(id, session.offer().await.map_err(Error::WebRtc)?)
            .await?;
        let answer = self.wait_for_answer(id, wait).await?;
        match session.apply_answer(answer).await.map_err(Error::WebRtc)? {
            AnswerOutcome::Ready => Ok(()),
            AnswerOutcome::TimedOut => Err(Error::PeerTimeout),
        }
    }

    /// Answer the offer using an `RtcSession` configured with `answerer: true`.
    pub async fn negotiate_answerer(
        &self,
        id: RoomId,
        session: &RtcSession,
        wait: Duration,
    ) -> Result<()> {
        let offer = self.wait_for_offer(id, wait).await?;
        self.publish_answer(id, session.answer(offer).await.map_err(Error::WebRtc)?)
            .await?;
        session.wait_ready().await.map_err(Error::WebRtc)
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: &Url) -> Result<T> {
        let response = self
            .database
            .request(Method::GET, url, false, |request| {
                request.timeout(REQUEST_TIMEOUT)
            })
            .await?;
        check(response)?.json().await.map_err(Error::request)
    }

    async fn publish(&self, id: RoomId, kind: DescriptionKind, sdp: String) -> Result<()> {
        validate_sdp(&sdp)?;
        let description = Description { kind, sdp };
        let url = self.database.url(id, Some(kind.key()));
        let response = self
            .database
            .request(Method::PUT, &url, false, |request| {
                request.timeout(REQUEST_TIMEOUT).json(&description)
            })
            .await?;
        check(response)?;
        Ok(())
    }

    async fn wait_for_description(
        &self,
        id: RoomId,
        kind: DescriptionKind,
        wait: Duration,
    ) -> Result<String> {
        let url = self.database.url(id, Some(kind.key()));
        tokio::time::timeout(wait, async {
            let mut refresh = false;
            let mut backoff = Duration::from_millis(100);
            loop {
                match self.listen_once(&url, refresh).await {
                    Ok(ListenerExit::Description(description)) => {
                        if description.kind != kind {
                            return Err(Error::Protocol(
                                "SDP type does not match the requested record",
                            ));
                        }
                        validate_sdp(&description.sdp)?;
                        return Ok(description.sdp);
                    }
                    Ok(ListenerExit::Reconnect { force_refresh }) => refresh = force_refresh,
                    Err(error) if error.retryable() => refresh = false,
                    Err(error) => return Err(error),
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        })
        .await
        .map_err(|_| Error::SignalingTimeout(kind))?
    }

    async fn listen_once(&self, url: &Url, refresh: bool) -> Result<ListenerExit> {
        let response = self
            .database
            .request(Method::GET, url, refresh, |request| {
                request.header(header::ACCEPT, "text/event-stream")
            })
            .await?;
        let response = check(response)?;
        let media_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());
        if media_type.is_none_or(|value| !value.trim().eq_ignore_ascii_case("text/event-stream")) {
            return Err(Error::Protocol("expected a Firebase event stream"));
        }

        let mut events = response.bytes_stream().eventsource();
        while let Some(event) = events.next().await {
            let event = event.map_err(|error| match error {
                EventStreamError::Transport(source) => Error::request(source),
                _ => Error::Protocol("invalid server-sent event"),
            })?;
            let description = match event.event.as_str() {
                "put" | "patch" => {
                    let update: Update = serde_json::from_str(&event.data)
                        .map_err(|_| Error::Protocol("invalid Firebase update"))?;
                    if event.event == "put" && update.path == "/" {
                        serde_json::from_value::<Option<Description>>(update.data)
                            .map_err(|_| Error::Protocol("invalid SDP record"))?
                    } else {
                        // A multi-location SDK write can arrive as a patch. Read the committed record.
                        self.get(url).await?
                    }
                }
                "cancel" => return Err(Error::AccessDenied),
                "auth_revoked" => {
                    return Ok(ListenerExit::Reconnect {
                        force_refresh: true,
                    });
                }
                _ => continue,
            };
            if let Some(description) = description {
                return Ok(ListenerExit::Description(description));
            }
        }
        Ok(ListenerExit::Reconnect {
            force_refresh: false,
        })
    }
}

#[derive(Deserialize)]
struct Update {
    path: String,
    data: Value,
}

enum ListenerExit {
    Description(Description),
    Reconnect { force_refresh: bool },
}

fn validate_sdp(sdp: &str) -> Result<()> {
    if sdp.is_empty() || sdp.len() > MAX_SDP_BYTES {
        return Err(Error::InvalidSdpLength);
    }
    Ok(())
}
