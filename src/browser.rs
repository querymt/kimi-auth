use crate::{KimiAuthError, Result};

/// Open a URL in the user's default web browser.
pub fn open_browser(url: &str) -> Result<()> {
    webbrowser::open(url)
        .map(|_| ())
        .map_err(|e| KimiAuthError::BrowserLaunch(format!("Failed to open browser: {e}")))
}
