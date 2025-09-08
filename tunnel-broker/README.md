## Tunnel Broker (TLS)

TLS-terminating broker for a tunnel service, built with Tokio + Rustls.

### Build

```bash
cargo build
```

### Generate self-signed cert (PKCS#8 key)

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -keyout key.pem -out cert.pem -subj "/CN=localhost"
# Convert to PKCS#8 (if needed)
openssl pkcs8 -topk8 -inform PEM -outform PEM -in key.pem -out key.pem -nocrypt
```

### Run

```bash
cargo run -- \
  --host 0.0.0.0 \
  --port 8443 \
  --cert ./cert.pem \
  --key ./key.pem
```

Environment variables are also supported: `BROKER_HOST`, `BROKER_PORT`, `BROKER_CERT`, `BROKER_KEY`.

### Test with `openssl s_client`

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost -quiet < <(echo hello)
```

You should see the server echo the line back.

