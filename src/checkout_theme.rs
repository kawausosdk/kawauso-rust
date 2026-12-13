//! Universal checkout page visual theme configuration for `/pay#<b64u>` fragments.

use serde::{Deserialize, Serialize};

use crate::checkout_types::CheckoutFragmentPayload;
use crate::pow::ClientError;

/// Universal checkout page visual theme serialized into `/pay#<b64u>` fragments.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CheckoutTheme {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub border_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_subtitle: Option<String>,
}

impl CheckoutTheme {
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn with_brand(mut self, brand: impl Into<String>) -> Self {
        self.brand = Some(brand.into());
        self
    }

    pub fn with_accent(mut self, accent: impl Into<String>) -> Self {
        self.accent = Some(accent.into());
        self
    }

    pub fn with_bg_mode(mut self, bg_mode: impl Into<String>) -> Self {
        self.bg_mode = Some(bg_mode.into());
        self
    }

    pub fn with_bg_color(mut self, bg_color: impl Into<String>) -> Self {
        self.bg_color = Some(bg_color.into());
        self
    }

    pub fn with_bg_url(mut self, bg_url: impl Into<String>) -> Self {
        self.bg_url = Some(bg_url.into());
        self
    }

    pub fn with_border_color(mut self, border_color: impl Into<String>) -> Self {
        self.border_color = Some(border_color.into());
        self
    }

    pub fn with_avatar_url(mut self, avatar_url: impl Into<String>) -> Self {
        self.avatar_url = Some(avatar_url.into());
        self
    }

    pub fn with_success_title(mut self, success_title: impl Into<String>) -> Self {
        self.success_title = Some(success_title.into());
        self
    }

    pub fn with_success_subtitle(mut self, success_subtitle: impl Into<String>) -> Self {
        self.success_subtitle = Some(success_subtitle.into());
        self
    }
}

fn non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn apply_checkout_theme(
    fragment: &mut CheckoutFragmentPayload,
    theme: &CheckoutTheme,
) -> Result<(), ClientError> {
    fragment.title = non_empty(theme.title.as_deref());
    fragment.brand = non_empty(theme.brand.as_deref());
    fragment.accent = non_empty(theme.accent.as_deref());
    if let Some(bg_mode) = non_empty(theme.bg_mode.as_deref()) {
        if !matches!(bg_mode.as_str(), "scenic" | "solid" | "custom") {
            return Err(ClientError::InvalidPayment(format!(
                "unsupported theme bg_mode: {bg_mode} (expected scenic, solid, or custom)"
            )));
        }
        fragment.bg_mode = Some(bg_mode);
    }
    fragment.bg_color = non_empty(theme.bg_color.as_deref());
    fragment.bg_url = non_empty(theme.bg_url.as_deref());
    fragment.border_color = non_empty(theme.border_color.as_deref());
    fragment.avatar_url = non_empty(theme.avatar_url.as_deref());
    fragment.success_title = non_empty(theme.success_title.as_deref());
    fragment.success_subtitle = non_empty(theme.success_subtitle.as_deref());
    Ok(())
}
