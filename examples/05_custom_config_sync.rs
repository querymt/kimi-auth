//! Kimi OAuth with custom configuration (synchronous).
//!
//! Required features: `blocking`
//!
//! Run with: cargo run --example 05_custom_config_sync

use kimi_auth::{OAuthClient, OAuthConfig};

fn main() -> anyhow::Result<()> {
    println!("=== Kimi OAuth - Custom Config (Sync) ===\n");

    let config = OAuthConfig::builder()
        .platform("my-cli")
        .app_version("1.2.3")
        .device_name("devbox")
        .device_model("linux-x86_64")
        .os_version("linux")
        .build();

    let client = OAuthClient::new(config)?;
    let flow = client.start_flow()?;

    println!("Visit: {}", flow.verification_uri_complete);
    println!("User code: {}", flow.user_code);
    println!("\nUse these values in your own UX and then call poll_for_token().");

    Ok(())
}
