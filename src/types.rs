use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const DEFAULT_CLIENT_ID: &str = "17e5f671-d194-4dfb-9706-5516cb48c098";
pub(crate) const DEFAULT_DEVICE_AUTHORIZATION_URL: &str =
    "https://auth.kimi.com/api/oauth/device_authorization";
pub(crate) const DEFAULT_TOKEN_URL: &str = "https://auth.kimi.com/api/oauth/token";

/// OAuth token set containing access token, refresh token, and expiration info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSet {
    /// The access token used to authenticate API requests.
    pub access_token: String,
    /// The refresh token used to obtain new access tokens.
    pub refresh_token: String,
    /// OAuth token type, typically `Bearer`.
    pub token_type: String,
    /// Unix timestamp (seconds) when the access token expires.
    pub expires_at: u64,
    /// Optional scope returned by the OAuth server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl TokenSet {
    /// Check if token is expired or about to expire in 5 minutes.
    pub fn is_expired(&self) -> bool {
        self.expires_in() <= Duration::from_secs(300)
    }

    /// Get the duration until token expiration.
    pub fn expires_in(&self) -> Duration {
        let now = now_unix_seconds();
        if self.expires_at > now {
            Duration::from_secs(self.expires_at - now)
        } else {
            Duration::ZERO
        }
    }
}

/// Device authorization flow information returned by Kimi.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthFlow {
    /// Device code used when polling for token issuance.
    pub device_code: String,
    /// User code shown to the user during authorization.
    pub user_code: String,
    /// Verification URL shown to the user.
    pub verification_uri: String,
    /// Verification URL with user code pre-filled.
    pub verification_uri_complete: String,
    /// Unix timestamp (seconds) when the device code expires.
    pub expires_at: u64,
    /// Polling interval in seconds suggested by OAuth server.
    pub interval: u64,
}

impl OAuthFlow {
    /// Check whether this device authorization flow has expired.
    pub fn is_expired(&self) -> bool {
        self.expires_in() == Duration::ZERO
    }

    /// Get remaining validity time for this device flow.
    pub fn expires_in(&self) -> Duration {
        let now = now_unix_seconds();
        if self.expires_at > now {
            Duration::from_secs(self.expires_at - now)
        } else {
            Duration::ZERO
        }
    }
}

/// Serializable OAuth flow state bundle.
///
/// Useful for storing transient flow state (device code + profile config)
/// between `start_flow` and `poll_for_token` in apps that cannot keep
/// structured state in memory (e.g. UI bridges, callback payloads).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthFlowState {
    pub config: OAuthConfig,
    pub flow: OAuthFlow,
}

impl OAuthFlowState {
    pub fn new(config: OAuthConfig, flow: OAuthFlow) -> Self {
        Self { config, flow }
    }

    pub fn into_parts(self) -> (OAuthConfig, OAuthFlow) {
        (self.config, self.flow)
    }
}

/// Polling options for token retrieval.
#[derive(Debug, Clone, Copy)]
pub struct PollOptions {
    /// Delay between polling attempts.
    pub poll_interval: Duration,
    /// Maximum time to continue polling.
    pub timeout: Duration,
}

impl PollOptions {
    /// Create poll options.
    pub fn new(poll_interval: Duration, timeout: Duration) -> Self {
        Self {
            poll_interval,
            timeout,
        }
    }
}

impl Default for PollOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            timeout: Duration::from_secs(600),
        }
    }
}

/// Configuration for Kimi device OAuth client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConfig {
    /// OAuth client identifier.
    pub client_id: String,
    /// Device authorization endpoint URL.
    pub device_authorization_url: String,
    /// OAuth token endpoint URL.
    pub token_url: String,
    /// `X-Msh-Platform` header value.
    pub platform: String,
    /// `X-Msh-Version` header value.
    pub app_version: String,
    /// `X-Msh-Device-Name` header value.
    pub device_name: String,
    /// `X-Msh-Device-Model` header value.
    pub device_model: String,
    /// `X-Msh-Os-Version` header value.
    pub os_version: String,
    /// `X-Msh-Device-Id` header value.
    pub device_id: String,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            client_id: default_client_id(),
            device_authorization_url: DEFAULT_DEVICE_AUTHORIZATION_URL.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            platform: "opencode".to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            device_name: default_device_name(),
            device_model: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            os_version: std::env::consts::OS.to_string(),
            device_id: uuid::Uuid::new_v4().to_string(),
        }
    }
}

impl OAuthConfig {
    /// Create a new config builder.
    pub fn builder() -> OAuthConfigBuilder {
        OAuthConfigBuilder::default()
    }
}

/// Builder for `OAuthConfig`.
#[derive(Debug, Clone, Default)]
pub struct OAuthConfigBuilder {
    client_id: Option<String>,
    device_authorization_url: Option<String>,
    token_url: Option<String>,
    platform: Option<String>,
    app_version: Option<String>,
    device_name: Option<String>,
    device_model: Option<String>,
    os_version: Option<String>,
    device_id: Option<String>,
}

impl OAuthConfigBuilder {
    /// Set OAuth client identifier.
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Set device authorization endpoint URL.
    pub fn device_authorization_url(mut self, url: impl Into<String>) -> Self {
        self.device_authorization_url = Some(url.into());
        self
    }

    /// Set token endpoint URL.
    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = Some(url.into());
        self
    }

    /// Set `X-Msh-Platform` header value.
    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = Some(platform.into());
        self
    }

    /// Set `X-Msh-Version` header value.
    pub fn app_version(mut self, app_version: impl Into<String>) -> Self {
        self.app_version = Some(app_version.into());
        self
    }

    /// Set `X-Msh-Device-Name` header value.
    pub fn device_name(mut self, device_name: impl Into<String>) -> Self {
        self.device_name = Some(device_name.into());
        self
    }

    /// Set `X-Msh-Device-Model` header value.
    pub fn device_model(mut self, device_model: impl Into<String>) -> Self {
        self.device_model = Some(device_model.into());
        self
    }

    /// Set `X-Msh-Os-Version` header value.
    pub fn os_version(mut self, os_version: impl Into<String>) -> Self {
        self.os_version = Some(os_version.into());
        self
    }

    /// Set `X-Msh-Device-Id` header value.
    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    /// Build `OAuthConfig`.
    pub fn build(self) -> OAuthConfig {
        let defaults = OAuthConfig::default();
        OAuthConfig {
            client_id: self.client_id.unwrap_or(defaults.client_id),
            device_authorization_url: self
                .device_authorization_url
                .unwrap_or(defaults.device_authorization_url),
            token_url: self.token_url.unwrap_or(defaults.token_url),
            platform: self.platform.unwrap_or(defaults.platform),
            app_version: self.app_version.unwrap_or(defaults.app_version),
            device_name: self.device_name.unwrap_or(defaults.device_name),
            device_model: self.device_model.unwrap_or(defaults.device_model),
            os_version: self.os_version.unwrap_or(defaults.os_version),
            device_id: self.device_id.unwrap_or(defaults.device_id),
        }
    }
}

/// Build a Kimi-CLI-style OAuth config from environment and host metadata.
///
/// This keeps `X-Msh-*` identity fields stable across login/refresh operations
/// and aligns defaults with Kimi coding endpoints.
pub fn kimi_cli_oauth_config() -> OAuthConfig {
    let identity = KimiCliIdentity::resolve();

    OAuthConfig::builder()
        .platform(identity.platform)
        .app_version(identity.app_version)
        .device_name(identity.device_name)
        .device_model(identity.device_model)
        .os_version(identity.os_version)
        .device_id(identity.device_id)
        .build()
}

#[derive(Debug)]
struct KimiCliIdentity {
    platform: String,
    app_version: String,
    device_name: String,
    device_model: String,
    os_version: String,
    device_id: String,
}

impl KimiCliIdentity {
    fn resolve() -> Self {
        let platform = resolve_identity_field(
            &["KIMI_MSH_PLATFORM"],
            || "kimi_cli".to_string(),
            "kimi_cli",
        );

        let app_version = resolve_identity_field(
            &["KIMI_MSH_VERSION"],
            || env!("CARGO_PKG_VERSION").to_string(),
            "0.0.0",
        );

        let device_name = resolve_identity_field(
            &["KIMI_MSH_DEVICE_NAME", "HOSTNAME", "COMPUTERNAME"],
            default_device_name,
            "unknown",
        );

        let device_model = resolve_identity_field(
            &["KIMI_MSH_DEVICE_MODEL"],
            || format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            "unknown",
        );

        let os_version = resolve_identity_field(
            &["KIMI_MSH_OS_VERSION", "OSTYPE"],
            || std::env::consts::OS.to_string(),
            "unknown",
        );

        let device_id = resolve_device_id(&device_name, &device_model, &os_version);

        Self {
            platform,
            app_version,
            device_name,
            device_model,
            os_version,
            device_id,
        }
    }
}

fn resolve_identity_field(
    env_keys: &[&str],
    default_value: impl FnOnce() -> String,
    fallback: &str,
) -> String {
    first_valid_env_value(env_keys)
        .or_else(|| sanitize_ascii_header_candidate(&default_value()))
        .unwrap_or_else(|| fallback.to_string())
}

fn first_valid_env_value(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .and_then(|value| sanitize_ascii_header_candidate(&value))
    })
}

fn resolve_device_id(device_name: &str, device_model: &str, os_version: &str) -> String {
    if let Some(explicit) = first_valid_env_value(&["KIMI_MSH_DEVICE_ID"]) {
        return explicit;
    }

    derive_device_id(device_name, device_model, os_version)
}

fn derive_device_id(device_name: &str, device_model: &str, os_version: &str) -> String {
    let seed = format!(
        "{}|{}|{}|{}",
        device_name, device_model, os_version, "kimi-auth-code"
    );

    let mut hasher_a = DefaultHasher::new();
    seed.hash(&mut hasher_a);
    let a = hasher_a.finish();

    let mut hasher_b = DefaultHasher::new();
    "kimi-auth-device-id-v1".hash(&mut hasher_b);
    seed.hash(&mut hasher_b);
    let b = hasher_b.finish();

    format!("{a:016x}{b:016x}")
}

fn sanitize_ascii_header_candidate(value: &str) -> Option<String> {
    let sanitized = value
        .chars()
        .filter(|ch| ch.is_ascii() && !ch.is_ascii_control())
        .collect::<String>();
    let sanitized = sanitized.trim();
    if sanitized.is_empty() {
        None
    } else {
        Some(sanitized.to_string())
    }
}

#[cfg(any(feature = "blocking", feature = "async"))]
#[derive(Debug, Deserialize)]
pub(crate) struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    #[serde(default)]
    pub interval: Option<u64>,
}

#[cfg(any(feature = "blocking", feature = "async"))]
#[derive(Debug, Deserialize)]
pub(crate) struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[cfg(any(feature = "blocking", feature = "async"))]
#[derive(Debug, Deserialize)]
pub(crate) struct OAuthErrorResponse {
    pub error: String,
    #[serde(default)]
    pub error_description: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

pub(crate) fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn default_client_id() -> String {
    std::env::var("KIMI_CLIENT_ID").unwrap_or_else(|_| DEFAULT_CLIENT_ID.to_string())
}

fn env_device_name() -> Option<String> {
    ["HOSTNAME", "COMPUTERNAME"].iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .and_then(|value| non_empty_trimmed(&value))
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn default_device_name() -> String {
    hostname::get()
        .ok()
        .and_then(|name| non_empty_trimmed(&name.to_string_lossy()))
        .or_else(env_device_name)
        .unwrap_or_else(|| "unknown-host".to_string())
}

#[cfg(target_arch = "wasm32")]
fn default_device_name() -> String {
    env_device_name().unwrap_or_else(|| "unknown-host".to_string())
}

fn non_empty_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{OAuthConfig, OAuthFlow, OAuthFlowState, kimi_cli_oauth_config};

    #[test]
    fn flow_state_round_trips_through_json() {
        let state = OAuthFlowState::new(
            OAuthConfig::builder().platform("kimi_cli").build(),
            OAuthFlow {
                device_code: "device".to_string(),
                user_code: "user".to_string(),
                verification_uri: "https://auth.kimi.com/verify".to_string(),
                verification_uri_complete: "https://auth.kimi.com/verify?code=user".to_string(),
                expires_at: 123456,
                interval: 5,
            },
        );

        let encoded = serde_json::to_string(&state).unwrap();
        let decoded: OAuthFlowState = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded.config.platform, "kimi_cli");
        assert_eq!(decoded.flow.device_code, "device");
        assert_eq!(decoded.flow.user_code, "user");
    }

    #[test]
    fn kimi_cli_oauth_config_populates_identity_fields() {
        let cfg = kimi_cli_oauth_config();
        assert!(!cfg.platform.is_empty());
        assert!(!cfg.app_version.is_empty());
        assert!(!cfg.device_name.is_empty());
        assert!(!cfg.device_model.is_empty());
        assert!(!cfg.os_version.is_empty());
        assert!(!cfg.device_id.is_empty());
    }

    #[test]
    fn sanitize_ascii_header_candidate_filters_control_chars() {
        let value = super::sanitize_ascii_header_candidate(" \n\tcli\u{0000} \r");
        assert_eq!(value.as_deref(), Some("cli"));
    }

    #[test]
    fn derive_device_id_is_deterministic_for_same_input() {
        let id_a = super::derive_device_id("host-a", "linux x86_64", "linux");
        let id_b = super::derive_device_id("host-a", "linux x86_64", "linux");
        let id_c = super::derive_device_id("host-b", "linux x86_64", "linux");

        assert_eq!(id_a, id_b);
        assert_ne!(id_a, id_c);
        assert_eq!(id_a.len(), 32);
    }
}
