//! TLS for every HTTP connection.
//!
//! The certificate can be replaced while the server runs, so renewing it
//! doesn't need a restart. Connections that are already open keep the
//! certificate they started with.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper::{Method, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, warn};

use crate::peer::Peer;
use crate::tunnel::Accepted;

/// How long a client gets to finish the TLS handshake, and then to send its
/// request headers. Without a limit, slow clients could hold connections open
/// until the server runs out.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long open connections get to finish when the server stops. WebSocket
/// connections don't end on their own, so they're closed after this.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection with no request in flight gets to close when the
/// server stops. A client that's gone without closing, such as a laptop
/// that went to sleep, never answers the goodbye, and waiting the whole
/// [`DRAIN_TIMEOUT`] for it made every restart take that long.
const IDLE_CLOSE: Duration = Duration::from_secs(1);

/// Holds the server's current certificate, and one for other names it
/// answers to.
#[derive(Debug, Default)]
pub struct CertStore {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    /// The certificate for other names, such as `autoconfig.example.com`
    /// for mail apps, by each name it's for. A client gets it only by
    /// asking for one of them.
    named: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("The certificate file doesn't contain a certificate.")]
    NoCertificate,
    #[error("Accordion couldn't read the certificate or key file: {0}")]
    Pem(#[from] pem::Error),
    #[error("The private key doesn't work with this certificate: {0}")]
    Key(#[from] rustls::Error),
}

impl CertStore {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Replaces the certificate with a PEM certificate chain, server
    /// certificate first, and its PEM private key. On error, the current
    /// certificate stays in place.
    pub fn set_pem(&self, chain_pem: &[u8], key_pem: &[u8]) -> Result<(), CertError> {
        let certified = certified(chain_pem, key_pem)?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(certified));
        Ok(())
    }

    /// Makes a PEM certificate chain and key the one for `names`, in place
    /// of any other names' certificate. On error, the current one stays.
    pub fn set_named_pem(
        &self,
        names: &[String],
        chain_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<(), CertError> {
        let certified = Arc::new(certified(chain_pem, key_pem)?);
        let named = names
            .iter()
            .map(|name| (name.to_ascii_lowercase(), certified.clone()))
            .collect();
        *self.named.write().unwrap_or_else(PoisonError::into_inner) = named;
        Ok(())
    }

    /// Stops answering for other names.
    pub fn clear_named(&self) {
        self.named
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The certificate and key a client asking for `name` gets, for signing
    /// with them, such as a configuration profile for Apple devices.
    pub fn certified(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = name
            && let Some(certified) = self
                .named
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&name.trim_end_matches('.').to_ascii_lowercase())
        {
            return Some(certified.clone());
        }
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn has_certificate(&self) -> bool {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

/// A certificate and its key from PEM.
fn certified(chain_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey, CertError> {
    let chain = CertificateDer::pem_slice_iter(chain_pem).collect::<Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err(CertError::NoCertificate);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    Ok(CertifiedKey::from_der(chain, key, &provider())?)
}

impl ResolvesServerCert for CertStore {
    // Every client gets the server's own certificate, unless it asks for one
    // of the other names. Without one, the handshake fails.
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.certified(client_hello.server_name())
    }
}

/// rustls's *ring* provider. rustls 0.23.48 deprecates it, since *ring* has
/// no post-quantum key exchange. Accordion keeps it until moving to aws-lc-rs
/// is decided, since that changes how every platform builds.
#[allow(deprecated)]
pub(crate) fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// TLS settings for the server: TLS 1.3, and HTTP/2 with a fallback to
/// HTTP/1.1.
///
/// TLS 1.2 is there for Windows, whose WebDAV client behind File Explorer
/// often allows nothing newer. rustls only offers forward-secret AEAD cipher
/// suites for TLS 1.2, and clients that support TLS 1.3 can't be pushed down
/// to 1.2.
pub fn server_config(certs: Arc<CertStore>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("ring supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(certs);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Serves `router` over TLS on `listener` until `shutdown` completes, then
/// waits briefly for open connections to finish.
///
/// Handlers can read both ends of the connection with `ConnectInfo<Peer>`,
/// or only the client's address with `ConnectInfo<SocketAddr>`.
pub async fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) {
    serve_listener(listener, Some(TlsAcceptor::from(config)), router, shutdown).await;
}

/// Serves `router` over plain HTTP on `listener`, the same way [`serve`]
/// serves HTTPS, for a server without a name, such as in development.
pub async fn serve_plain(
    listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()>,
) {
    serve_listener(listener, None, router, shutdown).await;
}

async fn serve_listener(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) {
    let (stop_sender, stop) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let connection = Peer {
                        local: stream.local_addr().unwrap_or(peer),
                        remote: peer,
                    };
                    connections.spawn(serve_connection(
                        acceptor.clone(),
                        stream,
                        connection,
                        router.clone(),
                        stop.clone(),
                    ));
                }
                Err(err) => {
                    // Usually the process is out of file handles. Pause
                    // rather than retrying in a tight loop.
                    warn!(%err, "couldn't accept a connection");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            // Collect finished connections so the set doesn't keep growing.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    let _ = stop_sender.send(true);
    if tokio::time::timeout(DRAIN_TIMEOUT, connections.join_all())
        .await
        .is_err()
    {
        debug!("closed connections that were still open at shutdown");
    }
}

/// Serves `router` to the connections that come through the tunnel
/// (decision 21) until `shutdown` completes, the same way [`serve`] serves
/// its listener's. Without `config`, it serves plain HTTP, for the redirect
/// to HTTPS.
pub async fn serve_tunnel(
    mut incoming: mpsc::Receiver<Accepted>,
    config: Option<Arc<ServerConfig>>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) {
    let acceptor = config.map(TlsAcceptor::from);
    let (stop_sender, stop) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = incoming.recv() => match accepted {
                Some(Accepted { stream, peer }) => {
                    connections.spawn(serve_connection(
                        acceptor.clone(),
                        stream,
                        peer,
                        router.clone(),
                        stop.clone(),
                    ));
                }
                // The tunnel's gone for good, but connections already open
                // can finish.
                None => {
                    shutdown.as_mut().await;
                    break;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    let _ = stop_sender.send(true);
    if tokio::time::timeout(DRAIN_TIMEOUT, connections.join_all())
        .await
        .is_err()
    {
        debug!("closed tunnel connections that were still open at shutdown");
    }
}

async fn serve_connection<S>(
    acceptor: Option<TlsAcceptor>,
    stream: S,
    connection: Peer,
    router: Router,
    stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer = connection.remote;
    let Some(acceptor) = acceptor else {
        serve_http(TokioIo::new(stream), connection, router, stop).await;
        return;
    };
    let mut stopping = stop.clone();
    let handshake = tokio::select! {
        handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => handshake,
        // Nothing's been asked for yet, so there's nothing to finish.
        _ = stopping.wait_for(|&stopped| stopped) => return,
    };
    let tls = match handshake {
        Ok(Ok(tls)) => tls,
        Ok(Err(err)) => {
            debug!(%peer, %err, "TLS handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "TLS handshake timed out");
            return;
        }
    };
    serve_http(TokioIo::new(tls), connection, router, stop).await;
}

/// Serves HTTP/1.1 or HTTP/2 on a connection, TLS or not, until it ends or
/// the server stops.
async fn serve_http<I>(
    io: TokioIo<I>,
    connection: Peer,
    router: Router,
    mut stop: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer = connection.remote;
    let in_flight = InFlight::default();
    let counting = in_flight.clone();
    let service = tower::service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(ConnectInfo(peer));
        request.extensions_mut().insert(ConnectInfo(connection));
        let mut counted = counting.start();
        let upgrades = request.method() == Method::CONNECT;
        let router = router.clone();
        async move {
            let Ok(response) = router.oneshot(request).await;
            // An upgraded connection, such as a WebSocket, is in use for as
            // long as it's open, with no request to show for it.
            if upgrades || response.status() == StatusCode::SWITCHING_PROTOCOLS {
                counted.keep();
            }
            Ok::<_, Infallible>(response.map(|body| {
                Body::new(Counted {
                    body,
                    counted: Some(counted),
                })
            }))
        }
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    builder.http2().timer(TokioTimer::new());
    let connection = builder.serve_connection_with_upgrades(io, TowerToHyperService::new(service));
    let mut connection = std::pin::pin!(connection);

    let result = tokio::select! {
        result = connection.as_mut() => result,
        _ = stop.changed() => {
            connection.as_mut().graceful_shutdown();
            // A request in flight gets until the server gives up on every
            // connection. With none, the connection only has to say goodbye.
            let mut requests = in_flight.0.subscribe();
            loop {
                let idle = *requests.borrow_and_update() == 0;
                tokio::select! {
                    result = connection.as_mut() => break result,
                    () = tokio::time::sleep(IDLE_CLOSE), if idle => {
                        debug!(%peer, "closed an idle connection that was still open at shutdown");
                        return;
                    }
                    _ = requests.changed() => {}
                }
            }
        }
    };
    if let Err(err) = result {
        debug!(%peer, %err, "connection ended with an error");
    }
}

/// How many requests a connection is answering, from when a request's
/// headers arrive until the last of its response has been handed over.
#[derive(Clone)]
struct InFlight(Arc<watch::Sender<usize>>);

impl Default for InFlight {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl InFlight {
    fn start(&self) -> OneRequest {
        self.0.send_modify(|requests| *requests += 1);
        OneRequest {
            in_flight: self.clone(),
            kept: false,
        }
    }
}

/// One request in [`InFlight`]'s count, until it's dropped.
struct OneRequest {
    in_flight: InFlight,
    kept: bool,
}

impl OneRequest {
    /// Leaves the request in the count for as long as the connection lasts.
    fn keep(&mut self) {
        self.kept = true;
    }
}

impl Drop for OneRequest {
    fn drop(&mut self) {
        if !self.kept {
            self.in_flight.0.send_modify(|requests| *requests -= 1);
        }
    }
}

/// A response body that keeps its request in the count until it ends or is
/// dropped.
struct Counted {
    body: Body,
    counted: Option<OneRequest>,
}

impl hyper::body::Body for Counted {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(context);
        if matches!(frame, Poll::Ready(None)) {
            self.counted = None;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
