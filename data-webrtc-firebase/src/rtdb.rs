use std::{net::IpAddr, sync::Arc, time::Duration};

use reqwest::{
    Client, ClientBuilder, Method, RequestBuilder, Response, StatusCode, Url, redirect::Policy,
};

use crate::{Error, IdTokenProvider, Result, RoomId};

pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct Database {
    endpoint: Url,
    http: Client,
    token_provider: Arc<dyn IdTokenProvider>,
}

impl Database {
    pub(crate) fn new(endpoint: &str, token_provider: impl IdTokenProvider) -> Result<Self> {
        let endpoint = database_url(endpoint)?;
        let http = client_builder()?
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(75))
            .redirect(Policy::custom(|attempt| {
                let target = attempt.url();
                let previous = attempt.previous();
                if previous.len() >= 5 {
                    return attempt.error("too many Firebase redirects");
                }
                if previous.first().is_some_and(|origin| {
                    origin.origin() == target.origin()
                        || (is_firebase_cloud(origin) && is_firebase_cloud(target))
                }) {
                    return attempt.follow();
                }
                attempt.stop()
            }))
            .build()
            .map_err(Error::request)?;
        Ok(Self {
            endpoint,
            http,
            token_provider: Arc::new(token_provider),
        })
    }

    pub(crate) fn url(&self, id: RoomId, child: Option<&str>) -> Url {
        let mut url = self.endpoint.clone();
        let path = match child {
            Some(child) => format!("/data_webrtc/v1/rooms/{id}/{child}.json"),
            None => format!("/data_webrtc/v1/rooms/{id}.json"),
        };
        url.set_path(&path);
        url
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        url: &Url,
        mut force_refresh: bool,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        loop {
            let token = self
                .token_provider
                .id_token(force_refresh)
                .await
                .map_err(Error::TokenProvider)?;
            if token.is_empty() || token.chars().any(char::is_whitespace) {
                return Err(Error::InvalidToken);
            }
            let mut authenticated = url.clone();
            authenticated.query_pairs_mut().append_pair("auth", &token);
            let response = configure(self.http.request(method.clone(), authenticated))
                .send()
                .await
                .map_err(Error::request)?;
            if response.status() != StatusCode::UNAUTHORIZED || force_refresh {
                return Ok(response);
            }
            force_refresh = true;
        }
    }
}

pub(crate) fn check(response: Response) -> Result<Response> {
    match response.status() {
        status if status.is_success() => Ok(response),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(Error::AccessDenied),
        status => Err(Error::Http(status)),
    }
}

fn client_builder() -> Result<ClientBuilder> {
    let builder = Client::builder();
    #[cfg(target_os = "android")]
    let builder = {
        // Firebase uses publicly trusted certificates. Use bundled trust anchors so a Rust
        // Android host can connect before initializing any Java-backed verifier.
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(Error::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        builder.tls_backend_preconfigured(tls)
    };
    Ok(builder)
}

fn database_url(endpoint: &str) -> Result<Url> {
    let url = Url::parse(endpoint).map_err(|_| Error::InvalidEndpoint)?;
    let Some(host) = url.host_str() else {
        return Err(Error::InvalidEndpoint);
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.fragment().is_some()
    {
        return Err(Error::InvalidEndpoint);
    }
    let query = url.query_pairs().collect::<Vec<_>>();
    let has_namespace =
        matches!(query.as_slice(), [(key, value)] if key == "ns" && !value.is_empty());
    if !query.is_empty() && !has_namespace {
        return Err(Error::InvalidEndpoint);
    }
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback && has_namespace => Ok(url),
        _ => Err(Error::InvalidEndpoint),
    }
}

fn is_firebase_cloud(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some_and(|host| {
            host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_external_database_and_namespaced_loopback() {
        assert!(database_url("https://another-project.europe-west1.firebasedatabase.app/").is_ok());
        assert!(database_url("http://[::1]:9000?ns=demo-webrtc").is_ok());
        assert!(database_url("http://127.0.0.1:9000/?ns=demo-webrtc").is_ok());
        for invalid in [
            "http://example.com/?ns=webrtc",
            "http://localhost:9000/",
            "https://example.com/?auth=credential",
            "https://example.com/existing-path",
            "https://name:password@example.com/",
        ] {
            assert!(matches!(database_url(invalid), Err(Error::InvalidEndpoint)));
        }
    }
}
