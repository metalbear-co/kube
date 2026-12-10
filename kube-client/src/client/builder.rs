use bytes::Bytes;
use http::{Request, Response, header::HeaderMap};
use hyper::{
    body::Incoming,
    rt::{Read, Write},
};
use hyper_timeout::TimeoutConnector;

use hyper_util::{
    client::legacy::connect::{Connection, HttpConnector},
    rt::TokioExecutor,
};

use jiff::Timestamp;
use std::time::Duration;
use tower::{BoxError, Layer, Service, ServiceBuilder, ServiceExt as _, retry::RetryLayer, util::BoxService};
use tower_http::{ServiceExt as _, classify::ServerErrorsFailureClass, trace::TraceLayer};
use tracing::Span;

use super::body::Body;
use crate::{
    Client, Config, Error, Result,
    client::{ConfigExt, auth::Auth, retry::RetryPolicy},
};

/// HTTP body of a dynamic backing type.
///
/// The suggested implementation type is [`crate::client::Body`].
pub type DynBody = dyn http_body::Body<Data = Bytes, Error = BoxError> + Send + Unpin;

/// Builder for [`Client`] instances with customized [tower](`Service`) middleware.
pub struct ClientBuilder<Svc> {
    service: Svc,
    default_ns: String,
    valid_until: Option<Timestamp>,
}

impl<Svc> ClientBuilder<Svc> {
    /// Construct a [`ClientBuilder`] from scratch with a fully custom [`Service`] stack.
    ///
    /// This method is only intended for advanced use cases, most users will want to use [`ClientBuilder::try_from`] instead,
    /// which provides a default stack as a starting point.
    pub fn new(service: Svc, default_namespace: impl Into<String>) -> Self
    where
        Svc: Service<Request<Body>>,
    {
        Self {
            service,
            default_ns: default_namespace.into(),
            valid_until: None,
        }
    }

    /// Add a [`Layer`] to the current [`Service`] stack.
    pub fn with_layer<L: Layer<Svc>>(self, layer: &L) -> ClientBuilder<L::Service> {
        let Self {
            service: stack,
            default_ns,
            valid_until,
        } = self;
        ClientBuilder {
            service: layer.layer(stack),
            default_ns,
            valid_until,
        }
    }

    /// Sets an expiration timestamp for the client.
    pub fn with_valid_until(self, valid_until: Option<Timestamp>) -> Self {
        ClientBuilder {
            service: self.service,
            default_ns: self.default_ns,
            valid_until,
        }
    }

    /// Build a [`Client`] instance with the current [`Service`] stack.
    pub fn build<B>(self) -> Client
    where
        Svc: Service<Request<Body>, Response = Response<B>> + Send + 'static,
        Svc::Future: Send + 'static,
        Svc::Error: Into<BoxError>,
        B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        Client::new(self.service, self.default_ns).with_valid_until(self.valid_until)
    }
}

pub type GenericService = BoxService<Request<Body>, Response<Box<DynBody>>, BoxError>;

#[cfg(feature = "http-proxy")]
fn with_proxy_basic_auth<C>(
    proxy_url: &http::Uri,
    mut connector: hyper_util::client::legacy::connect::proxy::Tunnel<C>,
) -> hyper_util::client::legacy::connect::proxy::Tunnel<C> {
    if let Some(authority) = proxy_url.authority()
        && let Some((userinfo, _)) = authority.as_str().split_once('@')
    {
        use base64::Engine;
        use http::HeaderValue;

        let value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(userinfo)
        );
        if let Ok(header) = HeaderValue::from_str(&value) {
            connector = connector.with_auth(header);
        }
    }

    connector
}

impl TryFrom<Config> for ClientBuilder<GenericService> {
    type Error = Error;

    /// Builds a default [`ClientBuilder`] stack from a given configuration
    fn try_from(config: Config) -> Result<Self> {
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        // Requests over this connection are small and each one waits for its response, which is
        // the pattern Nagle's algorithm delays. It is especially costly for long-lived streams
        // carried over the connection, such as port-forwards, where a request/response protocol
        // running inside the stream stalls on delayed ACKs.
        connector.set_nodelay(true);

        #[cfg(all(feature = "aws-lc-rs", feature = "rustls-tls"))]
        {
            if rustls::crypto::CryptoProvider::get_default().is_none() {
                // the only error here is if it's been initialized in between: we can ignore it
                // since our semantic is only to set the default value if it does not exist.
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            }
        }

        match config.proxy_url.as_ref() {
            Some(proxy_url) if proxy_url.scheme_str() == Some("socks5") => {
                #[cfg(feature = "socks5")]
                {
                    let connector = hyper_util::client::legacy::connect::proxy::SocksV5::new(
                        proxy_url.clone(),
                        connector,
                    );
                    let auth = config.resolve_auth()?;
                    make_generic_builder(connector, config, auth)
                }

                #[cfg(not(feature = "socks5"))]
                Err(Error::ProxyProtocolDisabled {
                    proxy_url: proxy_url.clone(),
                    protocol_feature: "kube/socks5",
                })
            }

            Some(proxy_url) if proxy_url.scheme_str() == Some("http") => {
                #[cfg(feature = "http-proxy")]
                {
                    let connector =
                        hyper_util::client::legacy::connect::proxy::Tunnel::new(proxy_url.clone(), connector);
                    let connector = with_proxy_basic_auth(proxy_url, connector);

                    let auth = config.resolve_auth()?;
                    make_generic_builder(connector, config, auth)
                }

                #[cfg(not(feature = "http-proxy"))]
                Err(Error::ProxyProtocolDisabled {
                    proxy_url: proxy_url.clone(),
                    protocol_feature: "kube/http-proxy",
                })
            }

            Some(proxy_url) if proxy_url.scheme_str() == Some("https") => {
                #[cfg(all(feature = "http-proxy", any(feature = "rustls-tls", feature = "openssl-tls")))]
                {
                    // The proxy's TLS connector presents the same exec identity as the cluster's.
                    let auth = config.resolve_auth()?;
                    let (exec_identity, _) = auth.exec_identity_pem();
                    #[cfg(feature = "rustls-tls")]
                    let proxy_connector =
                        config.rustls_https_connector_with_identity(connector, exec_identity)?;
                    #[cfg(all(not(feature = "rustls-tls"), feature = "openssl-tls"))]
                    let proxy_connector =
                        config.openssl_https_connector_with_identity(connector, exec_identity)?;

                    let connector =
                        hyper_util::client::legacy::connect::proxy::Tunnel::new(proxy_url.clone(), proxy_connector);
                    let connector = with_proxy_basic_auth(proxy_url, connector);

                    make_generic_builder(connector, config, auth)
                }

                #[cfg(all(feature = "http-proxy", not(any(feature = "rustls-tls", feature = "openssl-tls"))))]
                return Err(Error::TlsRequired);

                #[cfg(not(feature = "http-proxy"))]
                Err(Error::ProxyProtocolDisabled {
                    proxy_url: proxy_url.clone(),
                    protocol_feature: "kube/http-proxy",
                })
            }

            Some(proxy_url) => Err(Error::ProxyProtocolUnsupported {
                proxy_url: proxy_url.clone(),
            }),

            None => {
                let auth = config.resolve_auth()?;
                make_generic_builder(connector, config, auth)
            }
        }
    }
}

/// Helper function for implementation of [`TryFrom<Config>`] for [`ClientBuilder`].
/// Ignores [`Config::proxy_url`], which at this point is already handled.
///
/// `auth` is [`Config::auth_info`], resolved once by the caller. The auth layer, the TLS client
/// identity and the client's expiry all come from it, so an exec plugin runs once per build.
fn make_generic_builder<H>(
    connector: H,
    config: Config,
    auth: Auth,
) -> Result<ClientBuilder<GenericService>, Error>
where
    H: 'static + Clone + Send + Sync + Service<http::Uri>,
    H::Response: 'static + Connection + Read + Write + Send + Unpin,
    H::Future: 'static + Send,
    H::Error: 'static + Send + Sync + std::error::Error,
{
    let default_ns = config.default_namespace.clone();
    let (exec_identity, expiration) = auth.exec_identity_pem();
    let auth_layer = auth.into_layer();

    let client: hyper_util::client::legacy::Client<_, Body> = {
        // Current TLS feature precedence when more than one are set:
        // 1. rustls-tls
        // 2. openssl-tls
        // Create a custom client to use something else.
        // If TLS features are not enabled, http connector will be used.
        #[cfg(feature = "rustls-tls")]
        let connector = config.rustls_https_connector_with_identity(connector, exec_identity)?;
        #[cfg(all(not(feature = "rustls-tls"), feature = "openssl-tls"))]
        let connector = config.openssl_https_connector_with_identity(connector, exec_identity)?;
        // Without a TLS stack there is no handshake to present the identity in.
        #[cfg(all(not(feature = "rustls-tls"), not(feature = "openssl-tls")))]
        let _ = exec_identity;
        #[cfg(all(not(feature = "rustls-tls"), not(feature = "openssl-tls")))]
        if config.cluster_url.scheme() == Some(&http::uri::Scheme::HTTPS) {
            // no tls stack situation only works with http scheme
            return Err(Error::TlsRequired);
        }

        let mut connector = TimeoutConnector::new(connector);

        // Set the timeouts for the client
        connector.set_connect_timeout(config.connect_timeout);
        connector.set_read_timeout(config.read_timeout);
        connector.set_write_timeout(config.write_timeout);

        hyper_util::client::legacy::Builder::new(TokioExecutor::new()).build(connector)
    };

    let stack = ServiceBuilder::new().layer(config.base_uri_layer()).into_inner();
    #[cfg(feature = "gzip")]
    let stack = ServiceBuilder::new()
        .layer(stack)
        .layer(
            tower_http::decompression::DecompressionLayer::new()
                .no_br()
                .no_deflate()
                .no_zstd()
                .gzip(!config.disable_compression),
        )
        .into_inner();

    let service = ServiceBuilder::new()
        .layer(stack)
        .option_layer(config.default_retry.then_some(RetryLayer::new(RetryPolicy::server_retry())))
        .option_layer(auth_layer)
        .layer(config.extra_headers_layer()?)
        .layer(
            // Attribute names follow [Semantic Conventions].
            // [Semantic Conventions]: https://github.com/open-telemetry/opentelemetry-specification/blob/main/specification/trace/semantic_conventions/http.md
            TraceLayer::new_for_http()
                .make_span_with(|req: &Request<Body>| {
                    tracing::debug_span!(
                        "HTTP",
                         http.method = %req.method(),
                         http.url = %req.uri(),
                         http.status_code = tracing::field::Empty,
                         otel.name = req.extensions().get::<&'static str>().unwrap_or(&"HTTP"),
                         otel.kind = "client",
                         otel.status_code = tracing::field::Empty,
                    )
                })
                .on_request(|_req: &Request<Body>, _span: &Span| {
                    tracing::debug!("requesting");
                })
                .on_response(|res: &Response<Incoming>, _latency: Duration, span: &Span| {
                    let status = res.status();
                    span.record("http.status_code", status.as_u16());
                    if status.is_client_error() || status.is_server_error() {
                        span.record("otel.status_code", "ERROR");
                    }
                })
                // Explicitly disable `on_body_chunk`. The default does nothing.
                .on_body_chunk(())
                .on_eos(|_: Option<&HeaderMap>, _duration: Duration, _span: &Span| {
                    tracing::debug!("stream closed");
                })
                .on_failure(|ec: ServerErrorsFailureClass, _latency: Duration, span: &Span| {
                    // Called when
                    // - Calling the inner service errored
                    // - Polling `Body` errored
                    // - the response was classified as failure (5xx)
                    // - End of stream was classified as failure
                    span.record("otel.status_code", "ERROR");
                    match ec {
                        ServerErrorsFailureClass::StatusCode(status) => {
                            span.record("http.status_code", status.as_u16());
                            tracing::error!("failed with status {}", status)
                        }
                        ServerErrorsFailureClass::Error(err) => {
                            tracing::error!("failed with error {}", err)
                        }
                    }
                }),
        )
        .map_err(BoxError::from)
        .service(client);

    let client = ClientBuilder::new(
        service
            .map_response_body(|body| {
                Box::new(http_body_util::BodyExt::map_err(body, BoxError::from)) as Box<DynBody>
            })
            .boxed(),
        default_ns,
    )
    .with_valid_until(expiration);

    Ok(client)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "gzip")] use super::*;

    #[cfg(all(feature = "gzip", feature = "rustls-tls"))]
    #[tokio::test]
    async fn test_no_accept_encoding_header_sent_when_compression_disabled()
    -> Result<(), Box<dyn std::error::Error>> {
        use http::Uri;
        use std::net::SocketAddr;
        use tokio::net::{TcpListener, TcpStream};
        
        // setup a server that echoes back any encoding header value
        let addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let uri: Uri = format!("http://{}", local_addr).parse()?;

        tokio::spawn(async move {
            use http_body_util::Full;
            use hyper::{server::conn::http1, service::service_fn};
            use hyper_util::rt::{TokioIo, TokioTimer};
            use std::convert::Infallible;

            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let io: TokioIo<TcpStream> = TokioIo::new(tcp);

                tokio::spawn(async move {
                    http1::Builder::new()
                        .timer(TokioTimer::new())
                        .serve_connection(
                            io,
                            service_fn(|req| async move {
                                let response = req
                                    .headers()
                                    .get(http::header::ACCEPT_ENCODING)
                                    .map(|b| Bytes::copy_from_slice(b.as_bytes()))
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(Response::new(Full::new(response)))
                            }),
                        )
                        .await
                        .unwrap();
                });
            }
        });

        // confirm gzip echoed back with default config
        let config = Config { ..Config::new(uri) };
        let client = make_generic_builder(HttpConnector::new(), config.clone(), Auth::None)?.build();
        let response = client.request_text(http::Request::default()).await?;
        assert_eq!(&response, "gzip");

        // now disable and check empty string echoed back
        let config = Config {
            disable_compression: true,
            ..config
        };
        let client = make_generic_builder(HttpConnector::new(), config, Auth::None)?.build();
        let response = client.request_text(http::Request::default()).await?;
        assert_eq!(&response, "");

        Ok(())
    }
}

/// One client build runs the kubeconfig's exec plugin once, whatever it needs from the answer.
#[cfg(test)]
mod exec_plugin_runs_tests {
    use std::path::{Path, PathBuf};

    use jiff::Timestamp;

    use crate::{
        Client, Config,
        config::{ExecConfig, ExecInteractiveMode},
    };

    /// What the fake plugin prints, from `testdata/`.
    enum Credential {
        /// A bearer token with an expiry.
        Token,
        /// A client certificate and key, with an expiry.
        Certificate,
    }

    /// The expiry both credential files carry.
    const EXPIRATION: &str = "2099-01-01T00:00:00Z";

    fn testdata() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/client/testdata")
    }

    impl Credential {
        fn file(&self) -> PathBuf {
            testdata().join(match self {
                Credential::Token => "exec_credential_token.json",
                Credential::Certificate => "exec_credential_certificate.json",
            })
        }
    }

    /// A `Config` whose exec plugin appends a line to `runs` each time it runs.
    fn config_with_counting_plugin(cluster_url: &str, runs: &Path, credential: Credential) -> Config {
        let (command, mut args) = if cfg!(windows) {
            (
                testdata().join("count_exec_runs.cmd").display().to_string(),
                vec![],
            )
        } else {
            let script = testdata().join("count_exec_runs.sh").display().to_string();
            ("sh".to_owned(), vec![script])
        };
        args.push(runs.display().to_string());
        args.push(credential.file().display().to_string());

        let mut config = Config::new(cluster_url.parse().expect("the test cluster URL is valid"));
        config.auth_info.exec = Some(ExecConfig {
            api_version: Some("client.authentication.k8s.io/v1".to_owned()),
            command: Some(command),
            args: Some(args),
            interactive_mode: Some(ExecInteractiveMode::Never),
            ..ExecConfig::default()
        });
        config
    }

    /// How many times the fake plugin ran: one line per run, no file if it never ran.
    fn plugin_runs(runs: &Path) -> usize {
        match std::fs::read_to_string(runs) {
            Ok(lines) => lines.lines().count(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("failed to read the runs file {}: {error}", runs.display()),
        }
    }

    /// A token answer feeds the auth layer, the TLS setup and the client's expiry from one run.
    #[tokio::test]
    async fn a_client_build_runs_the_exec_plugin_once() {
        let dir = tempfile::tempdir().expect("a temp dir for the runs file");
        let runs = dir.path().join("runs");
        let config = config_with_counting_plugin("http://127.0.0.1:1", &runs, Credential::Token);

        Client::try_from(config).expect("the client builds from the plugin's token");

        assert_eq!(
            plugin_runs(&runs),
            1,
            "one client build needs the plugin's answer once"
        );
    }

    /// A certificate answer gives the TLS identity and the client's expiry from the same run.
    #[tokio::test]
    async fn a_certificate_from_the_exec_plugin_comes_from_one_run() {
        let dir = tempfile::tempdir().expect("a temp dir for the runs file");
        let runs = dir.path().join("runs");
        let config = config_with_counting_plugin("http://127.0.0.1:1", &runs, Credential::Certificate);

        let client = Client::try_from(config).expect("the client builds from the plugin's certificate");

        assert_eq!(
            plugin_runs(&runs),
            1,
            "the identity and its expiry must come from one answer, not two"
        );
        let expiration: Timestamp = EXPIRATION.parse().expect("the fixture expiry is a timestamp");
        assert_eq!(
            client.valid_until(),
            &Some(expiration),
            "the client expires with the certificate the plugin returned"
        );
    }

    /// Behind an `https://` proxy, the proxy's TLS connector reuses the same answer.
    #[cfg(all(feature = "http-proxy", any(feature = "rustls-tls", feature = "openssl-tls")))]
    #[tokio::test]
    async fn an_https_proxy_reuses_the_exec_plugin_answer() {
        let dir = tempfile::tempdir().expect("a temp dir for the runs file");
        let runs = dir.path().join("runs");
        let mut config = config_with_counting_plugin("http://127.0.0.1:1", &runs, Credential::Token);
        config.proxy_url = Some(
            "https://127.0.0.1:2"
                .parse()
                .expect("the test proxy URL is valid"),
        );

        Client::try_from(config).expect("the client builds behind the proxy");

        assert_eq!(
            plugin_runs(&runs),
            1,
            "the proxy's TLS setup must not run the plugin again"
        );
    }
}
