use goichi::tls::TlsConfig;
use goichi::{App, Context, Response, Result};

async fn hello(c: Context) -> Result<Response> {
    c.json(&serde_json::json!({
        "https": c.is_https(),
        "alpn": c.tls().and_then(|t| t.alpn()),
    }))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cert = std::env::var("TLS_CERT").unwrap_or_else(|_| "cert.pem".into());
    let key = std::env::var("TLS_KEY").unwrap_or_else(|_| "key.pem".into());
    let tls = TlsConfig::from_pem_files(cert, key)?;

    let mut app = App::new();
    app.get("/", hello);

    tokio::try_join!(
        App::https_redirect(8443).listen(":8080"),
        app.listen_tls(":8443", tls),
    )?;
    Ok(())
}
