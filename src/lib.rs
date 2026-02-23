//! # kimi-auth
//!
//! A Rust library for Kimi (Moonshot) OAuth Device Authorization.
//!
//! This library provides both synchronous (blocking) and asynchronous APIs for
//! authenticating with Kimi's OAuth device flow endpoints.
//!
//! ## Features
//!
//! - **Sync API** (default): Blocking operations for CLI and scripts
//! - **Async API** (optional): Async operations for async applications
//! - **Device Authorization Flow**: OAuth device flow suitable for CLI apps
//! - **Auto Polling**: Poll for token completion with built-in OAuth error handling
//! - **Token Refresh**: Refresh access tokens without full re-authentication
//! - **Browser Integration**: Optional helper to open verification URLs
//! - **No Token Storage**: You control how and where tokens are persisted
//!
//! ## Quick Start (Sync API)
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! use kimi_auth::{OAuthClient, OAuthConfig};
//! use std::io::{self, Write};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = OAuthClient::new(OAuthConfig::default())?;
//!     let flow = client.start_flow()?;
//!
//!     println!("Visit: {}", flow.verification_uri_complete);
//!     println!("Enter code: {}", flow.user_code);
//!
//!     print!("Press Enter after you authorize in browser... ");
//!     io::stdout().flush()?;
//!     let mut line = String::new();
//!     io::stdin().read_line(&mut line)?;
//!
//!     let tokens = client.poll_for_token(&flow)?;
//!     println!("Got access token! Expires in: {:?}", tokens.expires_in());
//!     Ok(())
//! }
//! # }
//! ```
//!
//! ## Quick Start (Async API)
//!
//! ```no_run
//! # #[cfg(feature = "async")]
//! # {
//! use kimi_auth::{AsyncOAuthClient, OAuthConfig};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let client = AsyncOAuthClient::new(OAuthConfig::default())?;
//! let flow = client.start_flow().await?;
//!
//! println!("Visit: {}", flow.verification_uri_complete);
//! println!("Enter code: {}", flow.user_code);
//!
//! let tokens = client.poll_for_token(&flow).await?;
//! println!("Got access token! Expires in: {:?}", tokens.expires_in());
//! # Ok(())
//! # }
//! # }
//! ```

mod error;
mod types;

#[cfg(any(feature = "blocking", feature = "async"))]
mod client;

#[cfg(feature = "browser")]
mod browser;

pub use error::{KimiAuthError, Result};
pub use types::{
    OAuthConfig, OAuthConfigBuilder, OAuthFlow, OAuthFlowState, PollOptions, TokenSet,
    kimi_cli_oauth_config,
};

#[cfg(feature = "blocking")]
pub use client::OAuthClient;

#[cfg(feature = "async")]
pub use client::AsyncOAuthClient;

#[cfg(feature = "browser")]
pub use browser::open_browser;
