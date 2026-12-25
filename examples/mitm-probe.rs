//! Lab probe for CVE-2026-114015 reproduction.
//!
//! Connects through a local SOCKS5 proxy (for example `opensnell-client`),
//! performs an HTTPS/1.1 request with a TLS client that accepts the malformed
//! leaf certificate (simulating an unpatched Apple TLS stack), and prints the
//! response. This is a test harness only; never trust it for real traffic.
//!
//! ```text
//! cargo run --features mitm --example mitm-probe -- \
//!   --proxy 127.0.0.1:1080 --url https://example.com/
//! ```

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut proxy = "127.0.0.1:1080".to_owned();
    let mut url = "https://example.com/".to_owned();
    let mut method = "GET".to_owned();
    let mut body: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--proxy" => {
                i += 1;
                proxy = args.get(i).ok_or("missing --proxy value")?.clone();
            }
            "--url" => {
                i += 1;
                url = args.get(i).ok_or("missing --url value")?.clone();
            }
            "--method" => {
                i += 1;
                method = args.get(i).ok_or("missing --method value")?.clone();
            }
            "--body" => {
                i += 1;
                body = Some(args.get(i).ok_or("missing --body value")?.clone());
            }
            "-h" | "--help" => {
                println!(
                    "usage: mitm-probe [--proxy host:port] [--url https://host/path] [--method GET] [--body data]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
        i += 1;
    }

    let rest = url
        .strip_prefix("https://")
        .ok_or("--url must start with https://")?;
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h, port)
        } else {
            (authority, 443)
        }
    } else {
        (authority, 443)
    };
    let host = host.trim_matches(['[', ']']);

    let mut tcp = TcpStream::connect(&proxy).await?;
    socks_connect(&mut tcp, host, port).await?;

    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_owned())?
    };
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;

    let body_bytes = body.as_deref().unwrap_or("").as_bytes();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: mitm-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if !body_bytes.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    request.push_str("\r\n");
    tls.write_all(request.as_bytes()).await?;
    if !body_bytes.is_empty() {
        tls.write_all(body_bytes).await?;
    }
    tls.flush().await?;

    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    let text = String::from_utf8_lossy(&response);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    println!("{head}\r\n\r\n{}", &body[..body.len().min(2000)]);
    Ok(())
}

async fn socks_connect(stream: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
    stream.write_all(&[5, 1, 0]).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [5, 0] {
        return Err(io::Error::other("SOCKS5 method negotiation failed"));
    }
    let mut req = Vec::new();
    req.push(5);
    req.push(1);
    req.push(0);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        req.push(3);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 connect failed with code {}",
            head[1]
        )));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        _ => return Err(io::Error::other("unknown SOCKS5 address type")),
    };
    let mut rest = vec![0u8; skip];
    stream.read_exact(&mut rest).await?;
    Ok(())
}
