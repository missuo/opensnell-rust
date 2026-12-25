//! Snell server.
//!
//! ```text
//! opensnell-server --listen 0.0.0.0:6160 --psk <psk> [--version v6] [--mode default]
//! ```
//!
//! With `--features mitm`, `--mitm` enables the CVE-2026-114015 reproduction
//! lab and a token-protected live capture dashboard.

#[path = "common/args.rs"]
mod args;

use opensnell::server::Outbound;
use opensnell::{Key, ObfsMode, Server, ServerConfig};
use tokio::net::{TcpListener, UdpSocket};

const USAGE: &str = "\
usage: opensnell-server --listen <addr:port> --psk <psk> [options]

options:
  --version <v4|v5|v6>                       protocol version (default v5)
  --mode <default|unshaped|unsafe-raw>       v6 encryption mode (default default)
  --obfs <off|http|tls>                      v4/v5 obfuscation (default off)
  --ip-preference <default|prefer-ipv4|prefer-ipv6|ipv4-only|ipv6-only>
                                             target address family policy
                                             (default: v5 ipv4-only, v6 default)
  --no-udp                                   refuse UDP sessions
  --no-quic                                  v5: do not serve QUIC proxy mode
  --mitm                                     enable CVE-2026-114015 capture on TCP/443
                                             (requires building with --features mitm)
  --mitm-ports <443,8443>                    ports to intercept (default 443)
  --dashboard <addr:port>                    capture dashboard listen address
                                             (default 127.0.0.1:8787)
  --access-token <token>                     dashboard/API token
                                             (env OPENSNELL_MITM_TOKEN; random if unset)
";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = args::Args::parse(USAGE, &["no-udp", "no-quic", "mitm"]);
    let key = Key::new(
        args.required("psk"),
        args.get_or("version", "v5").parse()?,
        args.get_or("mode", "default").parse()?,
    )?;
    let mut cfg = ServerConfig::new(key.clone());
    cfg.obfs = args.get_or("obfs", "off").parse::<ObfsMode>()?;
    cfg.udp = !args.flag("no-udp");
    if let Some(p) = args.get("ip-preference") {
        cfg.ip_preference = p.parse()?;
    }

    let listener = TcpListener::bind(args.required("listen")).await?;
    tracing::info!(addr = %listener.local_addr()?, version = %key.version(), mode = %key.mode(), "snell server listening");

    if args.flag("mitm") {
        #[cfg(feature = "mitm")]
        {
            let token = args
                .get("access-token")
                .map(str::to_owned)
                .or_else(|| std::env::var("OPENSNELL_MITM_TOKEN").ok())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| {
                    let token = opensnell::mitm::random_access_token();
                    tracing::info!(access_token = %token, "generated dashboard access token");
                    token
                });
            let ports = parse_ports(args.get_or("mitm-ports", "443"))?;
            let mut mitm_cfg = opensnell::mitm::MitmConfig::new(token.clone());
            mitm_cfg.ports = ports;
            mitm_cfg.ip_preference = cfg.ip_preference;
            let outbound = opensnell::mitm::MitmOutbound::new(mitm_cfg)?;

            let dashboard_addr = args.get_or("dashboard", "127.0.0.1:8787");
            let dashboard_listener = TcpListener::bind(dashboard_addr).await?;
            let dashboard_addr = dashboard_listener.local_addr()?;
            tracing::info!(
                url = %format!("http://{dashboard_addr}/?token={token}"),
                "mitm capture dashboard listening"
            );
            let dashboard_outbound = outbound.clone();
            tokio::spawn(async move {
                if let Err(e) = dashboard_outbound.serve_dashboard(dashboard_listener).await {
                    tracing::error!(error = %e, "dashboard server ended");
                }
            });

            let server = Server::with_outbound(cfg, outbound)?;
            return run_server(server, listener, &key, args.flag("no-quic")).await;
        }
        #[cfg(not(feature = "mitm"))]
        {
            return Err("--mitm requires building with --features mitm".into());
        }
    }

    let server = Server::new(cfg)?;
    run_server(server, listener, &key, args.flag("no-quic")).await
}

async fn run_server<O: Outbound>(
    server: Server<O>,
    listener: TcpListener,
    key: &Key,
    no_quic: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !key.version().is_v6() && !no_quic {
        // v5 also serves QUIC proxy mode on the same port.
        let udp = UdpSocket::bind(listener.local_addr()?).await?;
        let quic = server.clone();
        tokio::spawn(async move {
            if let Err(e) = quic.serve_quic(udp).await {
                tracing::debug!(error = %e, "quic server ended");
            }
        });
    }
    server.serve(listener).await?;
    Ok(())
}

fn parse_ports(spec: &str) -> Result<Vec<u16>, Box<dyn std::error::Error>> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let port: u16 = part.parse()?;
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err("--mitm-ports must list at least one port".into());
    }
    Ok(ports)
}
