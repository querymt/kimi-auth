//! Basic Kimi OAuth device flow (asynchronous).
//!
//! Required features: `async`
//!
//! Run with: cargo run --example 03_basic_manual_async --features async

use kimi_auth::{AsyncOAuthClient, OAuthConfig};
use std::io::{self, Write};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Basic Manual Flow (Async) ===\n");

    let client = AsyncOAuthClient::new(OAuthConfig::default())?;
    let flow = client.start_flow().await?;

    println!("1) Visit: {}", flow.verification_uri_complete);
    println!("2) Enter this code: {}", flow.user_code);
    println!("3) Approve the device in your browser\n");

    print!("Press Enter once authorization is complete... ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;

    println!("\nPolling for access token...");
    let tokens = client.poll_for_token(&flow).await?;

    println!("\nSuccess!");
    println!(
        "Access token: {}...",
        &tokens.access_token[..30.min(tokens.access_token.len())]
    );
    println!("Expires in: {:?}", tokens.expires_in());

    Ok(())
}
