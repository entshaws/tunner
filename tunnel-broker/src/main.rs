use std::{fs::File, io::BufReader, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use clap::Parser;
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, ServerConfig};
use tokio::{net::TcpListener, signal, io::{AsyncReadExt, AsyncWriteExt}};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info};
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Parser, Debug, Clone)]
#[command(name = "tunnel-broker", version, about = "TLS broker for tunnel service")] 
struct Args {
    /// Host to bind
    #[arg(long, env = "BROKER_HOST", default_value = "0.0.0.0")]
    host: String,

    /// Port to bind
    #[arg(long, env = "BROKER_PORT", default_value_t = 8443)]
    port: u16,

    /// Path to PEM certificate chain file
    #[arg(long, env = "BROKER_CERT", default_value = "./cert.pem")]
    cert: String,

    /// Path to PEM private key file
    #[arg(long, env = "BROKER_KEY", default_value = "./key.pem")]
    key: String,
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).with_context(|| format!("opening cert file {path}"))?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .context("parsing certificates from PEM")?;
    Ok(certs)
}

fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("opening key file {path}"))?;
    let mut reader = BufReader::new(file);
    if let Some(key) = rustls_pemfile::pkcs8_private_keys(&mut reader).next() {
        return Ok(PrivateKeyDer::from(key.context("reading PKCS8 key")?));
    }
    anyhow::bail!("no PKCS#8 private key found in {path}")
}

fn build_tls_config(args: &Args) -> Result<Arc<ServerConfig>> {
    let certs = load_certs(&args.cert)?;
    let key = load_private_key(&args.key)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building rustls server config")?;
    Ok(Arc::new(config))
}

#[tokio::main]
async fn main() -> Result<()> {
    // logging
    let _ = fmt().with_env_filter(EnvFilter::from_default_env()).try_init();

    let args = Args::parse();
    let addr: SocketAddr = format!("{}:{}", args.host, args.port).parse().context("parsing bind addr")?;
    let tls_config = build_tls_config(&args)?;

    let listener = TcpListener::bind(addr).await?;
    info!(%addr, cert=%args.cert, key=%args.key, "broker listening (TLS)");

    let acceptor = TlsAcceptor::from(tls_config);

    let shutdown = async {
        let _ = signal::ctrl_c().await;
        info!("shutdown signal received");
    };

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                info!("stopping accept loop");
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            match acceptor.accept(stream).await {
                                Ok(mut tls_stream) => {
                                    info!(%peer, "tls accepted");
                                    // placeholder echo: read once and write back
                                    let mut buf = vec![0u8; 4096];
                                    match tls_stream.read(&mut buf).await {
                                        Ok(n) if n > 0 => {
                                            let _ = tls_stream.write_all(&buf[..n]).await;
                                        }
                                        Ok(_) => {}
                                        Err(e) => error!(%peer, error=%e, "read error"),
                                    }
                                }
                                Err(e) => error!(%peer, error=%e, "tls handshake failed"),
                            }
                        });
                    }
                    Err(e) => error!(error=%e, "accept failed"),
                }
            }
        }
    }

    Ok(())
}
