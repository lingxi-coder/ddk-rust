use std::sync::OnceLock;

use data_webrtc::{IceConfig, IceServer};
use serde::Deserialize;
use tokio::runtime::{Builder, Runtime};

static RUNTIME: OnceLock<std::io::Result<Runtime>> = OnceLock::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Server {
    urls: Vec<String>,
    #[serde(default)]
    username: String,
    #[serde(default)]
    credential: String,
}

pub(super) fn ice_config(servers: Vec<Server>) -> IceConfig {
    IceConfig {
        servers: servers
            .into_iter()
            .map(|server| IceServer {
                urls: server.urls,
                username: server.username,
                credential: server.credential,
            })
            .collect(),
        ..Default::default()
    }
}

pub(super) fn runtime() -> Result<&'static Runtime, String> {
    RUNTIME
        .get_or_init(|| {
            Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("DG WebRTC")
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(|error| error.to_string())
}
