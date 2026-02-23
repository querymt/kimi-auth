//! Kimi OAuth device flow with automatic browser opening (synchronous).
//!
//! Required features: `blocking`, `browser`
//!
//! Run with: cargo run --example 02_with_browser_sync

use kimi_auth::{OAuthClient, OAuthConfig, open_browser};
use std::io::{self, Write};

fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Browser Auto-Open (Sync) ===\n");

    let client = OAuthClient::new(OAuthConfig::default())?;
    let flow = client.start_flow()?;

    println!("User code: {}", flow.user_code);
    println!("Opening browser at: {}", flow.verification_uri_complete);

    match open_browser(&flow.verification_uri_complete) {
        Ok(_) => println!("Browser opened. Complete authorization in your browser."),
        Err(e) => {
            println!("Could not open browser: {e}");
            println!("Please open manually: {}", flow.verification_uri_complete);
        }
    }

    print!("\nPress Enter after authorization... ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;

    let tokens = client.poll_for_token(&flow)?;

    println!("\nSuccess!");
    println!(
        "Access token: {}...",
        &tokens.access_token[..30.min(tokens.access_token.len())]
    );
    println!("Expires in: {:?}", tokens.expires_in());

    Ok(())
}
