//! Kimi OAuth device flow with refresh token usage (synchronous).
//!
//! Required features: `blocking`
//!
//! Run with: cargo run --example 04_refresh_token_sync

use kimi_auth::{OAuthClient, OAuthConfig};
use std::io::{self, Write};

fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Refresh Token (Sync) ===\n");

    let client = OAuthClient::new(OAuthConfig::default())?;
    let flow = client.start_flow()?;

    println!("Visit: {}", flow.verification_uri_complete);
    println!("Enter code: {}\n", flow.user_code);

    print!("Press Enter after authorization... ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;

    let tokens = client.poll_for_token(&flow)?;
    println!("\nGot initial access token.");
    println!(
        "Refresh token: {}...",
        &tokens.refresh_token[..30.min(tokens.refresh_token.len())]
    );

    println!("Refreshing access token...");
    let refreshed = client.refresh_token(&tokens.refresh_token)?;

    println!(
        "Success! Refreshed access token expires in: {:?}",
        refreshed.expires_in()
    );

    Ok(())
}
