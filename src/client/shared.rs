use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use std::time::Duration;

use crate::types::{
    DeviceAuthorizationResponse, OAuthErrorResponse, TokenResponse, now_unix_seconds,
};
use crate::{KimiAuthError, OAuthConfig, OAuthFlow, PollOptions, Result, TokenSet};

pub(super) const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub(super) const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub(super) enum PollDirective {
    Continue,
    SlowDown(Option<u64>),
    Denied,
    Expired,
    Fail(KimiAuthError),
}

pub(super) fn validate_config(config: &OAuthConfig) -> Result<()> {
    validate_non_empty(&config.client_id, "client_id")?;
    validate_non_empty(&config.device_authorization_url, "device_authorization_url")?;
    validate_non_empty(&config.token_url, "token_url")?;
    validate_non_empty(&config.platform, "platform")?;
    validate_non_empty(&config.app_version, "app_version")?;
    validate_non_empty(&config.device_name, "device_name")?;
    validate_non_empty(&config.device_model, "device_model")?;
    validate_non_empty(&config.os_version, "os_version")?;
    validate_non_empty(&config.device_id, "device_id")?;

    url::Url::parse(&config.device_authorization_url)?;
    url::Url::parse(&config.token_url)?;

    Ok(())
}

pub(super) fn validate_flow(flow: &OAuthFlow) -> Result<()> {
    validate_non_empty(&flow.device_code, "flow.device_code")?;
    validate_non_empty(&flow.user_code, "flow.user_code")?;
    validate_non_empty(&flow.verification_uri, "flow.verification_uri")?;
    validate_non_empty(
        &flow.verification_uri_complete,
        "flow.verification_uri_complete",
    )?;

    if flow.interval == 0 {
        return Err(KimiAuthError::InvalidConfig(
            "flow.interval must be greater than zero".to_string(),
        ));
    }

    Ok(())
}

pub(super) fn validate_poll_options(options: PollOptions) -> Result<()> {
    if options.poll_interval < MIN_POLL_INTERVAL {
        return Err(KimiAuthError::InvalidConfig(
            "poll_interval must be at least 1 second".to_string(),
        ));
    }

    if options.timeout.is_zero() {
        return Err(KimiAuthError::InvalidConfig(
            "timeout must be greater than zero".to_string(),
        ));
    }

    Ok(())
}

pub(super) fn default_poll_options(flow: &OAuthFlow) -> PollOptions {
    let timeout = flow.expires_in();
    PollOptions {
        poll_interval: Duration::from_secs(flow.interval.max(1)),
        timeout: if timeout.is_zero() {
            Duration::from_secs(1)
        } else {
            timeout
        },
    }
}

pub(super) fn build_device_headers(config: &OAuthConfig) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );

    insert_header(&mut headers, "x-msh-platform", &config.platform)?;
    insert_header(&mut headers, "x-msh-version", &config.app_version)?;
    insert_header(&mut headers, "x-msh-device-name", &config.device_name)?;
    insert_header(&mut headers, "x-msh-device-model", &config.device_model)?;
    insert_header(&mut headers, "x-msh-os-version", &config.os_version)?;
    insert_header(&mut headers, "x-msh-device-id", &config.device_id)?;

    Ok(headers)
}

pub(super) fn parse_http_error(status: u16, body: String) -> KimiAuthError {
    if let Some(error) = parse_oauth_error(&body) {
        KimiAuthError::OAuth(format_oauth_error(&error))
    } else {
        KimiAuthError::Http { status, body }
    }
}

pub(super) fn classify_poll_error(status: u16, body: &str) -> PollDirective {
    if let Some(error) = parse_oauth_error(body) {
        match error.error.as_str() {
            "authorization_pending" => PollDirective::Continue,
            "slow_down" => PollDirective::SlowDown(error.interval),
            "expired_token" => PollDirective::Expired,
            "access_denied" => PollDirective::Denied,
            _ => PollDirective::Fail(KimiAuthError::OAuth(format_oauth_error(&error))),
        }
    } else {
        PollDirective::Fail(KimiAuthError::Http {
            status,
            body: body.to_string(),
        })
    }
}

pub(super) fn next_poll_interval(current: Duration, server_interval: Option<u64>) -> Duration {
    if let Some(interval_seconds) = server_interval {
        Duration::from_secs(interval_seconds.max(1))
    } else {
        current.saturating_add(Duration::from_secs(5))
    }
}

pub(super) fn flow_from_response(response: DeviceAuthorizationResponse) -> Result<OAuthFlow> {
    validate_non_empty(&response.device_code, "device_code")?;
    validate_non_empty(&response.user_code, "user_code")?;
    validate_non_empty(&response.verification_uri, "verification_uri")?;

    let verification_uri_complete = response
        .verification_uri_complete
        .unwrap_or_else(|| response.verification_uri.clone());

    validate_non_empty(&verification_uri_complete, "verification_uri_complete")?;

    Ok(OAuthFlow {
        device_code: response.device_code,
        user_code: response.user_code,
        verification_uri: response.verification_uri,
        verification_uri_complete,
        expires_at: now_unix_seconds() + response.expires_in,
        interval: response.interval.unwrap_or(5).max(1),
    })
}

pub(super) fn token_from_response(
    response: TokenResponse,
    refresh_fallback: Option<&str>,
) -> Result<TokenSet> {
    validate_non_empty(&response.access_token, "access_token")?;

    let refresh_token = response
        .refresh_token
        .or_else(|| refresh_fallback.map(std::borrow::ToOwned::to_owned))
        .ok_or_else(|| {
            KimiAuthError::InvalidResponse(
                "missing refresh_token in token response and no fallback provided".to_string(),
            )
        })?;

    validate_non_empty(&refresh_token, "refresh_token")?;

    let expires_in = response.expires_in.unwrap_or(3600);
    let token_type = response.token_type.unwrap_or_else(|| "Bearer".to_string());

    Ok(TokenSet {
        access_token: response.access_token,
        refresh_token,
        token_type,
        expires_at: now_unix_seconds() + expires_in,
        scope: response.scope,
    })
}

fn parse_oauth_error(body: &str) -> Option<OAuthErrorResponse> {
    serde_json::from_str::<OAuthErrorResponse>(body)
        .ok()
        .filter(|error| !error.error.trim().is_empty())
}

fn format_oauth_error(error: &OAuthErrorResponse) -> String {
    if let Some(description) = error.error_description.as_deref()
        && !description.trim().is_empty()
    {
        return format!("{} ({description})", error.error);
    }
    error.error.clone()
}

fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) -> Result<()> {
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|e| KimiAuthError::InvalidConfig(format!("invalid header name '{name}': {e}")))?;
    let header_value = HeaderValue::from_str(value).map_err(|e| {
        KimiAuthError::InvalidConfig(format!("invalid header value for '{name}': {e}"))
    })?;
    headers.insert(header_name, header_value);
    Ok(())
}

fn validate_non_empty(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        Err(KimiAuthError::InvalidConfig(format!(
            "{field} cannot be empty"
        )))
    } else {
        Ok(())
    }
}
