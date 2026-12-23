//! Test-only loopback adapter for the real self-hosted relay router. The
//! production relay binary intentionally binds all interfaces; this lab
//! harness never does. All requests still use the normal signed relay wire.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args()
        .nth(1)
        .ok_or("ephemeral lab port required")?
        .parse()?;
    let relay = peerpact_relay::Relay::with_auth(peerpact_relay::RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let tcp = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(tcp, peerpact_relay::relay_router(relay)).await?;
    Ok(())
}
