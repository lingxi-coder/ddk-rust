//! The HTTP client the identity-provider integrations use by default.

use std::time::Duration;

/// Longest wait for a TCP and TLS connection to an identity provider.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A client whose requests give up after `request_timeout`, connection included.
///
/// Without a deadline a provider that accepts the connection and never answers holds the
/// caller, and any lock it holds, indefinitely.
pub(crate) fn client(request_timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .build()
        // Building fails only when the TLS backend cannot initialize, as `Client::new` does.
        .unwrap_or_default()
}

/// Token endpoints return small documents. Bound decoded bytes even without Content-Length.
#[cfg(any(feature = "token-exchange", feature = "agent-federation"))]
pub(crate) async fn token_body(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    let limit = if response.status().is_success() { 1024 * 1024 } else { 4096 };
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url().to_string())? {
        if chunk.len() > limit - bytes.len() {
            if response.status().is_success() {
                return Err("token response exceeds 1 MiB".into());
            }
            bytes.extend_from_slice(&chunk[..limit - bytes.len()]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(all(test, any(feature = "token-exchange", feature = "agent-federation")))]
mod tests {
    use super::*;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    #[tokio::test]
    async fn token_documents_are_bounded_and_errors_only_read_a_prefix() {
        let server = MockServer::start().await;
        for status in [200, 400] {
            let route = format!("/{status}");
            Mock::given(path(route.as_str()))
                .respond_with(
                    ResponseTemplate::new(status).set_body_string("x".repeat(1024 * 1024 + 1)),
                )
                .mount(&server)
                .await;
            let response = client(Duration::from_secs(5))
                .get(format!("{}{route}", server.uri()))
                .send()
                .await
                .unwrap();
            let body = token_body(response).await;
            if status == 200 {
                assert!(body.is_err());
            } else {
                assert_eq!(body.unwrap().len(), 4096);
            }
        }
    }
}
