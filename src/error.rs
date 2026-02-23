use thiserror::Error;

/// Error types for Kimi OAuth device authorization.
#[derive(Error, Debug)]
pub enum KimiAuthError {
    #[error("Failed to create OAuth client: {0}")]
    ClientCreation(String),

    #[error("Device authorization failed: {0}")]
    DeviceAuthorization(String),

    #[error("Token polling failed: {0}")]
    TokenPolling(String),

    #[error("Token refresh failed: {0}")]
    TokenRefresh(String),

    #[error("Authorization timed out before completion")]
    AuthorizationTimeout,

    #[error("Authorization denied by user")]
    AuthorizationDenied,

    #[error("Device code expired")]
    DeviceCodeExpired,

    #[error("Invalid response from OAuth server: {0}")]
    InvalidResponse(String),

    #[cfg(any(feature = "blocking", feature = "async"))]
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("HTTP error: {status}: {body}")]
    Http { status: u16, body: String },

    #[error("OAuth error: {0}")]
    OAuth(String),

    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    #[cfg(feature = "browser")]
    #[error("Failed to open browser: {0}")]
    BrowserLaunch(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Result type alias for Kimi authentication operations.
pub type Result<T> = std::result::Result<T, KimiAuthError>;
