use std::time::Instant;

use futures_timer::Delay;

use super::shared::{
    DEVICE_CODE_GRANT_TYPE, PollDirective, build_device_headers, classify_poll_error,
    default_poll_options, flow_from_response, next_poll_interval, parse_http_error,
    token_from_response, validate_config, validate_flow, validate_poll_options,
};
use crate::types::{DeviceAuthorizationResponse, TokenResponse};
use crate::{KimiAuthError, OAuthConfig, OAuthFlow, PollOptions, Result, TokenSet};

/// Asynchronous Kimi OAuth device authorization client.
pub struct AsyncOAuthClient {
    config: OAuthConfig,
    http_client: reqwest::Client,
}

impl AsyncOAuthClient {
    /// Create a new async OAuth client with the given configuration.
    pub fn new(config: OAuthConfig) -> Result<Self> {
        validate_config(&config)?;
        Ok(Self {
            config,
            http_client: reqwest::Client::new(),
        })
    }

    /// Start device authorization flow.
    ///
    /// This method calls Kimi's device authorization endpoint and returns
    /// the device code + user code data required for user authentication.
    pub async fn start_flow(&self) -> Result<OAuthFlow> {
        let response = self
            .http_client
            .post(&self.config.device_authorization_url)
            .headers(build_device_headers(&self.config)?)
            .form(&[("client_id", self.config.client_id.as_str())])
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            let error = parse_http_error(status, body);
            return Err(KimiAuthError::DeviceAuthorization(error.to_string()));
        }

        let payload: DeviceAuthorizationResponse = response.json().await?;
        flow_from_response(payload)
    }

    /// Poll token endpoint until authorization is completed.
    pub async fn poll_for_token(&self, flow: &OAuthFlow) -> Result<TokenSet> {
        let options = default_poll_options(flow);
        self.poll_for_token_with_options(flow, options).await
    }

    /// Poll token endpoint with explicit polling options.
    pub async fn poll_for_token_with_options(
        &self,
        flow: &OAuthFlow,
        options: PollOptions,
    ) -> Result<TokenSet> {
        validate_flow(flow)?;
        validate_poll_options(options)?;

        if flow.is_expired() {
            return Err(KimiAuthError::DeviceCodeExpired);
        }

        let started = Instant::now();
        let mut poll_interval = options.poll_interval;

        loop {
            if started.elapsed() >= options.timeout {
                return Err(KimiAuthError::AuthorizationTimeout);
            }

            let response = self
                .http_client
                .post(&self.config.token_url)
                .headers(build_device_headers(&self.config)?)
                .form(&[
                    ("grant_type", DEVICE_CODE_GRANT_TYPE),
                    ("device_code", flow.device_code.as_str()),
                    ("client_id", self.config.client_id.as_str()),
                ])
                .send()
                .await?;

            if response.status().is_success() {
                let payload: TokenResponse = response.json().await?;
                return token_from_response(payload, None);
            }

            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();

            match classify_poll_error(status, &body) {
                PollDirective::Continue => {
                    Delay::new(poll_interval).await;
                }
                PollDirective::SlowDown(server_interval) => {
                    poll_interval = next_poll_interval(poll_interval, server_interval);
                    Delay::new(poll_interval).await;
                }
                PollDirective::Denied => return Err(KimiAuthError::AuthorizationDenied),
                PollDirective::Expired => return Err(KimiAuthError::DeviceCodeExpired),
                PollDirective::Fail(error) => {
                    return Err(KimiAuthError::TokenPolling(error.to_string()));
                }
            }
        }
    }

    /// Refresh an access token using a refresh token.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<TokenSet> {
        if refresh_token.trim().is_empty() {
            return Err(KimiAuthError::TokenRefresh(
                "refresh token cannot be empty".to_string(),
            ));
        }

        let response = self
            .http_client
            .post(&self.config.token_url)
            .headers(build_device_headers(&self.config)?)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", self.config.client_id.as_str()),
            ])
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            let error = parse_http_error(status, body);
            return Err(KimiAuthError::TokenRefresh(error.to_string()));
        }

        let payload: TokenResponse = response.json().await?;
        token_from_response(payload, Some(refresh_token))
    }
}

impl Default for AsyncOAuthClient {
    fn default() -> Self {
        Self::new(OAuthConfig::default()).expect("Failed to create OAuth client with defaults")
    }
}
