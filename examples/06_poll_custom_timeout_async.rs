//! Kimi OAuth async flow with custom polling options.
//!
//! Required features: `async`
//!
//! Run with: cargo run --example 06_poll_custom_timeout_async --features async

use kimi_auth::{AsyncOAuthClient, OAuthConfig, PollOptions};
use std::time::Duration;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Custom Poll Options (Async) ===\n");

    let client = AsyncOAuthClient::new(OAuthConfig::default())?;
    let flow = client.start_flow().await?;

    println!("Visit: {}", flow.verification_uri_complete);
    println!("User code: {}", flow.user_code);

    let options = PollOptions::new(Duration::from_secs(3), Duration::from_secs(120));
    println!("\nPolling with interval=3s and timeout=120s...");

    let tokens = client.poll_for_token_with_options(&flow, options).await?;

    println!(
        "Success! Access token expires in: {:?}",
        tokens.expires_in()
    );

    Ok(())
}
