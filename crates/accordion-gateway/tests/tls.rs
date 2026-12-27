//! Serves real TLS connections on a local port and connects to them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use accordion_gateway::Peer;
use accordion_gateway::tls::{self, CertError, CertStore};
use axum::Router;
use axum::extract::ConnectInfo;
use axum::routing::get;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const NAME: &str = "accordion.example.com";

/// How long `/slow` takes to answer: longer than an idle connection gets
/// when the server stops, and well within what a busy one gets.
const SLOW: Duration = Duration::from_secs(2);

struct TestCert {
    chain_pem: String,
    key_pem: String,
    der: CertificateDer<'static>,
}

fn new_cert() -> TestCert {
    let certified = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    TestCert {
        chain_pem: certified.cert.pem(),
        key_pem: certified.signing_key.serialize_pem(),
        der: certified.cert.der().clone(),
    }
}

struct TestServer {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start(certs: Arc<CertStore>) -> TestServer {
    let router = Router::new()
        .route(
            "/",
            get(
                |ConnectInfo(remote): ConnectInfo<SocketAddr>,
                 ConnectInfo(peer): ConnectInfo<Peer>| async move {
                    assert_eq!(peer.remote, remote);
                    assert!(peer.on_home_network());
                    format!("hello {} at {}", remote.ip(), peer.local.ip())
                },
            ),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(SLOW).await;
                "slow and whole"
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(tls::serve(
        listener,
        tls::server_config(certs),
        router,
        async {
            let _ = stopped.await;
        },
    ));
    TestServer {
        address,
        stop,
        task,
    }
}

/// Sends one HTTP/1.1 request, trusting only `trusted`, and returns the
/// whole response.
async fn get_root(
    address: SocketAddr,
    trusted: &CertificateDer<'static>,
) -> std::io::Result<String> {
    get_root_with(address, trusted, &[&rustls::version::TLS13])
        .await
        .map(|(_, response)| response)
}

/// Like [`get_root`], from a client that offers only `versions`. Also
/// returns the TLS version the server chose.
async fn get_root_with(
    address: SocketAddr,
    trusted: &CertificateDer<'static>,
    versions: &[&'static SupportedProtocolVersion],
) -> std::io::Result<(ProtocolVersion, String)> {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let stream = TcpStream::connect(address).await?;
    let mut tls = connector
        .connect(ServerName::try_from(NAME).unwrap(), stream)
        .await?;
    let version = tls.get_ref().1.protocol_version().unwrap();
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut response = String::new();
    tls.read_to_string(&mut response).await?;
    Ok((version, response))
}

#[tokio::test]
async fn serves_requests_over_tls_with_the_client_address() {
    let cert = new_cert();
    let certs = CertStore::new();
    certs
        .set_pem(cert.chain_pem.as_bytes(), cert.key_pem.as_bytes())
        .unwrap();
    let server = start(certs).await;

    let response = get_root(server.address, &cert.der).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response.ends_with("hello 127.0.0.1 at 127.0.0.1"),
        "{response}"
    );

    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}

#[tokio::test]
async fn prefers_tls_1_3_and_serves_tls_1_2_for_windows() {
    let cert = new_cert();
    let certs = CertStore::new();
    certs
        .set_pem(cert.chain_pem.as_bytes(), cert.key_pem.as_bytes())
        .unwrap();
    let server = start(certs).await;

    let both = [&rustls::version::TLS13, &rustls::version::TLS12];
    let (version, _) = get_root_with(server.address, &cert.der, &both)
        .await
        .unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_3);

    // Like File Explorer's WebDAV client on many Windows PCs.
    let (version, response) = get_root_with(server.address, &cert.der, &[&rustls::version::TLS12])
        .await
        .unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_2);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}

#[tokio::test]
async fn uses_a_replaced_certificate_without_restarting() {
    let first = new_cert();
    let second = new_cert();
    let certs = CertStore::new();
    certs
        .set_pem(first.chain_pem.as_bytes(), first.key_pem.as_bytes())
        .unwrap();
    let server = start(certs.clone()).await;
    assert!(get_root(server.address, &first.der).await.is_ok());

    certs
        .set_pem(second.chain_pem.as_bytes(), second.key_pem.as_bytes())
        .unwrap();
    assert!(get_root(server.address, &second.der).await.is_ok());
    assert!(get_root(server.address, &first.der).await.is_err());

    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}

#[tokio::test]
async fn refuses_connections_until_there_is_a_certificate() {
    let cert = new_cert();
    let certs = CertStore::new();
    assert!(!certs.has_certificate());
    let server = start(certs).await;

    assert!(get_root(server.address, &cert.der).await.is_err());

    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}

/// Shakes hands asking for `name`, trusting only `trusted`.
async fn shake_hands(
    address: SocketAddr,
    trusted: &CertificateDer<'static>,
    name: &'static str,
) -> std::io::Result<()> {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = TcpStream::connect(address).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name).unwrap(), stream)
        .await
        .map(drop)
}

#[tokio::test]
async fn answers_other_names_with_their_own_certificate() {
    const OTHER: &str = "autoconfig.example.com";
    let own = new_cert();
    let other = rcgen::generate_simple_self_signed(vec![OTHER.to_owned()]).unwrap();
    let certs = CertStore::new();
    certs
        .set_pem(own.chain_pem.as_bytes(), own.key_pem.as_bytes())
        .unwrap();
    certs
        .set_named_pem(
            &[OTHER.to_owned()],
            other.cert.pem().as_bytes(),
            other.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
    let server = start(certs.clone()).await;

    shake_hands(server.address, other.cert.der(), OTHER)
        .await
        .unwrap();
    shake_hands(server.address, &own.der, NAME).await.unwrap();
    assert!(
        shake_hands(server.address, other.cert.der(), NAME)
            .await
            .is_err()
    );

    certs.clear_named();
    assert!(
        shake_hands(server.address, other.cert.der(), OTHER)
            .await
            .is_err(),
        "the server's own certificate isn't for that name"
    );

    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}

#[test]
fn keeps_the_current_certificate_when_the_new_one_is_bad() {
    let first = new_cert();
    let second = new_cert();
    let certs = CertStore::new();
    certs
        .set_pem(first.chain_pem.as_bytes(), first.key_pem.as_bytes())
        .unwrap();

    let mismatched = certs.set_pem(first.chain_pem.as_bytes(), second.key_pem.as_bytes());
    assert!(
        matches!(mismatched, Err(CertError::Key(_))),
        "{mismatched:?}"
    );
    let empty = certs.set_pem(b"", first.key_pem.as_bytes());
    assert!(matches!(empty, Err(CertError::NoCertificate)), "{empty:?}");
    assert!(certs.has_certificate());
}

/// Connects over TLS, offering `protocols`, and sends nothing yet.
async fn connect(
    address: SocketAddr,
    trusted: &CertificateDer<'static>,
    protocols: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    let stream = TcpStream::connect(address).await.unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(NAME).unwrap(), stream)
        .await
        .unwrap()
}

async fn start_with_a_certificate() -> (TestServer, CertificateDer<'static>) {
    let cert = new_cert();
    let certs = CertStore::new();
    certs
        .set_pem(cert.chain_pem.as_bytes(), cert.key_pem.as_bytes())
        .unwrap();
    (start(certs).await, cert.der)
}

#[tokio::test]
async fn stopping_doesnt_wait_for_a_client_that_never_answers() {
    let (server, trusted) = start_with_a_certificate().await;

    // An HTTP/2 client that greets the server, then goes quiet without
    // closing, like a laptop that went to sleep. Stopping asks it to
    // confirm the goodbye, and it never does.
    let mut quiet = connect(server.address, &trusted, &[b"h2"]).await;
    quiet
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    quiet.flush().await.unwrap();
    // The server's own settings arrive once it's serving HTTP/2.
    let mut settings = [0; 9];
    quiet.read_exact(&mut settings).await.unwrap();

    let stopping = Instant::now();
    server.stop.send(()).unwrap();
    server.task.await.unwrap();
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "stopping took {:?} with a quiet client connected",
        stopping.elapsed()
    );
    drop(quiet);
}

#[tokio::test]
async fn stopping_doesnt_wait_for_a_handshake_that_hasnt_started() {
    let (server, _) = start_with_a_certificate().await;
    let silent = TcpStream::connect(server.address).await.unwrap();
    // Long enough for the server to have accepted the connection.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let stopping = Instant::now();
    server.stop.send(()).unwrap();
    server.task.await.unwrap();
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "stopping took {:?} with a silent connection open",
        stopping.elapsed()
    );
    drop(silent);
}

#[tokio::test]
async fn stopping_lets_a_request_in_flight_finish() {
    let (server, trusted) = start_with_a_certificate().await;
    let mut client = connect(server.address, &trusted, &[b"http/1.1"]).await;
    client
        .write_all(format!("GET /slow HTTP/1.1\r\nHost: {NAME}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    // Long enough for the request to have reached its handler.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let stopping = Instant::now();
    server.stop.send(()).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    server.task.await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("slow and whole"), "{response}");
    assert!(stopping.elapsed() >= SLOW - Duration::from_millis(400));
}

// The provider the gateway uses, which rustls 0.23.48 deprecates.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
