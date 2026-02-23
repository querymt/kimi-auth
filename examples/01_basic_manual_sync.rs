//! Basic Kimi OAuth device flow (synchronous/blocking).
//!
//! Required features: `blocking`
//!
//! Run with: cargo run --example 01_basic_manual_sync

use kimi_auth::{OAuthClient, OAuthConfig};
use std::io::{self, Write};

fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Basic Manual Flow (Sync) ===\n");

    let client = OAuthClient::new(OAuthConfig::default())?;
    let flow = client.start_flow()?;

    println!("1) Visit: {}", flow.verification_uri_complete);
    println!("2) Enter this code: {}", flow.user_code);
    println!("3) Approve the device in your browser\n");

    print!("Press Enter once authorization is complete... ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;

    println!("\nPolling for access token...");
    let tokens = client.poll_for_token(&flow)?;

    println!("\nSuccess!");
    println!(
        "Access token: {}...",
        &tokens.access_token[..30.min(tokens.access_token.len())]
    );
    println!(
        "Refresh token: {}...",
        &tokens.refresh_token[..30.min(tokens.refresh_token.len())]
    );
    println!("Expires in: {:?}", tokens.expires_in());

    Ok(())
}
