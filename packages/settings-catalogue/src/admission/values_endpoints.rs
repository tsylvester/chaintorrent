//! Implementations for `ValidatedHttpsEndpointUrl`, `ValidatedLoopbackHttpUrl`, `ValidatedServiceEndpointUrl`, `ValidatedRpcEndpointList`, `ValidatedTrackerUrlList`, `ValidatedScheduleWindowList`, `ValidatedExplicitFirewallPortRange`, and `ValidatedFirewallPortSelection` in [`super`].

use std::collections::BTreeSet;
use std::fmt::{Display, Formatter};

use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use firewall_port::declaration::{FirewallPortSelectionMode, MAX_EXPLICIT_FIREWALL_PORT_SPAN};

use crate::declaration::{
    MAX_DISCOVERY_TRACKER_URLS, MAX_QUORUM_RPC_ENDPOINTS, MAX_SEEDING_SCHEDULE_WINDOWS,
    SeedingScheduleWindow, SettingIdentifier, SettingValueDomainKind, SettingsBoundFieldKind,
    SettingsLoopbackPort, SettingsLoopbackPortConstructorParams,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsLocalRefusalCause,
};

use super::interface_identifiers::{
    LoopbackHostKind, MAX_ENDPOINT_URL_BYTES, MIN_ENDPOINT_URL_BYTES,
    ValidatedExplicitFirewallPortRangeReturn, ValidatedHttpsEndpointUrlReturn,
    ValidatedLoopbackHttpUrlReturn, ValidatedRpcEndpointListReturn,
    ValidatedScheduleWindowListReturn, ValidatedServiceEndpointUrlReturn,
    ValidatedTrackerUrlListReturn,
};
use super::interface_values_paths::{
    HttpsServiceEndpointParams, LoopbackHttpFromPortParams, SingleFirewallPortRangeParams,
    SingleScheduleWindowParams, SingleTrackerUrlParams, ValidatedExplicitFirewallPortRange,
    ValidatedExplicitFirewallPortRangeConstructorParams, ValidatedFirewallPortSelection,
    ValidatedHttpsEndpointUrl, ValidatedHttpsEndpointUrlConstructorParams,
    ValidatedLoopbackHttpUrl, ValidatedLoopbackHttpUrlConstructorParams, ValidatedRpcEndpointList,
    ValidatedRpcEndpointListConstructorParams, ValidatedScheduleWindowList,
    ValidatedScheduleWindowListConstructorParams, ValidatedServiceEndpointFromKindParams,
    ValidatedServiceEndpointKind, ValidatedServiceEndpointUrl,
    ValidatedServiceEndpointUrlConstructorParams, ValidatedTrackerUrlList,
    ValidatedTrackerUrlListConstructorParams,
};
use super::values_paths::setting_failure_context;

fn invalid_endpoint_url_error(
    setting: SettingIdentifier,
    expected_domain: SettingValueDomainKind,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
            expected_domain: Some(expected_domain),
            bound_field: None,
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

fn secret_url_credentials_error(setting: SettingIdentifier) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::SecretMaterialRefused {
            material_kind: None,
            custody_class: None,
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

fn split_authority(after_scheme: &str) -> (&str, &str) {
    match after_scheme.find(['/', '?', '#']) {
        Some(idx) => {
            let authority = after_scheme.get(..idx).unwrap_or("");
            let remainder = after_scheme.get(idx..).unwrap_or("");
            (authority, remainder)
        }
        None => (after_scheme, ""),
    }
}

fn has_disallowed_url_bytes(raw: &str) -> bool {
    raw.bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'#' || !b.is_ascii())
}

fn validate_authority_host_and_optional_port(authority: &str) -> bool {
    if authority.is_empty() {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return false;
        };
        let host = rest.get(..close_idx).unwrap_or("");
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        let after_bracket = rest.get(close_idx.saturating_add(1)..).unwrap_or("");
        if after_bracket.is_empty() {
            return true;
        }
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return false;
        };
        return port_str.parse::<u16>().is_ok_and(|p| p >= 1);
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    match port_opt {
        Some(port_str) => port_str.parse::<u16>().is_ok_and(|p| p >= 1),
        None => true,
    }
}

impl ValidatedHttpsEndpointUrl {
    /// Admits a bounded remote `"https://..."` endpoint URL refusing embedded `@` credentials, whitespace/control bytes, and fragments (`ST-03`, `ST-08`, `XA-11`).
    pub fn try_new(
        params: ValidatedHttpsEndpointUrlConstructorParams,
    ) -> ValidatedHttpsEndpointUrlReturn {
        let domain = params.setting.catalogue_entry().value_domain;
        if let Some(after_scheme) = params.raw_url.strip_prefix("https://") {
            let (authority, _) = split_authority(after_scheme);
            if authority.contains('@') {
                return Err(secret_url_credentials_error(params.setting));
            }
            if params.raw_url.len() < MIN_ENDPOINT_URL_BYTES
                || params.raw_url.len() > MAX_ENDPOINT_URL_BYTES
                || has_disallowed_url_bytes(&params.raw_url)
                || !validate_authority_host_and_optional_port(authority)
            {
                return Err(invalid_endpoint_url_error(params.setting, domain));
            }
            return Ok(Self {
                url: params.raw_url,
            });
        }
        Err(invalid_endpoint_url_error(params.setting, domain))
    }

    /// Borrows the validated remote HTTPS endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }
}

impl Display for ValidatedHttpsEndpointUrl {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.url)
    }
}

impl ValidatedLoopbackHttpUrl {
    /// Admits a bounded loopback `"http://(127.0.0.1|[::1]|localhost):<unprivileged-port>..."` URL (`ST-03`, `ST-08`).
    pub fn try_new(
        params: ValidatedLoopbackHttpUrlConstructorParams,
    ) -> ValidatedLoopbackHttpUrlReturn {
        let domain = params.setting.catalogue_entry().value_domain;
        let Some(after_scheme) = params.raw_url.strip_prefix("http://") else {
            return Err(invalid_endpoint_url_error(params.setting, domain));
        };
        let (authority, _) = split_authority(after_scheme);
        if authority.contains('@') {
            return Err(secret_url_credentials_error(params.setting));
        }
        if params.raw_url.len() < MIN_ENDPOINT_URL_BYTES
            || params.raw_url.len() > MAX_ENDPOINT_URL_BYTES
            || has_disallowed_url_bytes(&params.raw_url)
        {
            return Err(invalid_endpoint_url_error(params.setting, domain));
        }
        let (host, port_str) = if let Some(rest) = authority.strip_prefix("127.0.0.1:") {
            (LoopbackHostKind::Ipv4Loopback, rest)
        } else if let Some(rest) = authority.strip_prefix("[::1]:") {
            (LoopbackHostKind::Ipv6Loopback, rest)
        } else if let Some(rest) = authority.strip_prefix("localhost:") {
            (LoopbackHostKind::Localhost, rest)
        } else {
            return Err(invalid_endpoint_url_error(params.setting, domain));
        };
        let Ok(raw_port) = port_str.parse::<u16>() else {
            return Err(invalid_endpoint_url_error(params.setting, domain));
        };
        let Ok(port) =
            SettingsLoopbackPort::try_new(SettingsLoopbackPortConstructorParams { port: raw_port })
        else {
            return Err(invalid_endpoint_url_error(params.setting, domain));
        };
        Ok(Self {
            host,
            port,
            url: params.raw_url,
        })
    }

    /// Infallibly constructs a loopback HTTP endpoint URL from closed [`LoopbackHostKind`] and validated [`SettingsLoopbackPort`].
    #[must_use]
    pub fn from_loopback_port(params: LoopbackHttpFromPortParams) -> Self {
        let url = format!(
            "http://{}:{}",
            params.host.host_literal(),
            params.port.get()
        );
        Self {
            host: params.host,
            port: params.port,
            url,
        }
    }

    /// Returns the validated [`LoopbackHostKind`].
    #[must_use]
    pub const fn host(&self) -> LoopbackHostKind {
        self.host
    }

    /// Returns the validated unprivileged [`SettingsLoopbackPort`].
    #[must_use]
    pub const fn port(&self) -> SettingsLoopbackPort {
        self.port
    }

    /// Borrows the validated loopback HTTP URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }
}

impl Display for ValidatedLoopbackHttpUrl {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.url)
    }
}

impl ValidatedServiceEndpointUrl {
    /// Routes `"https://"` through [`ValidatedHttpsEndpointUrl::try_new`] and `"http://"` through [`ValidatedLoopbackHttpUrl::try_new`], refusing all other schemes.
    pub fn try_new(
        params: ValidatedServiceEndpointUrlConstructorParams,
    ) -> ValidatedServiceEndpointUrlReturn {
        if params.raw_url.starts_with("https://") {
            let url =
                ValidatedHttpsEndpointUrl::try_new(ValidatedHttpsEndpointUrlConstructorParams {
                    setting: params.setting,
                    raw_url: params.raw_url,
                })?;
            return Ok(Self {
                kind: ValidatedServiceEndpointKind::HttpsRemote(url),
            });
        }
        if params.raw_url.starts_with("http://") {
            let url =
                ValidatedLoopbackHttpUrl::try_new(ValidatedLoopbackHttpUrlConstructorParams {
                    setting: params.setting,
                    raw_url: params.raw_url,
                })?;
            return Ok(Self {
                kind: ValidatedServiceEndpointKind::LoopbackHttp(url),
            });
        }
        let domain = params.setting.catalogue_entry().value_domain;
        Err(invalid_endpoint_url_error(params.setting, domain))
    }

    /// Infallibly wraps an already-validated [`ValidatedServiceEndpointKind`].
    #[must_use]
    pub fn from_validated(params: ValidatedServiceEndpointFromKindParams) -> Self {
        Self { kind: params.kind }
    }

    /// Infallibly wraps a validated remote [`ValidatedHttpsEndpointUrl`].
    #[must_use]
    pub fn from_https(params: HttpsServiceEndpointParams) -> Self {
        Self {
            kind: ValidatedServiceEndpointKind::HttpsRemote(params.url),
        }
    }

    /// Borrows the inner [`ValidatedServiceEndpointKind`].
    #[must_use]
    pub const fn kind(&self) -> &ValidatedServiceEndpointKind {
        &self.kind
    }

    /// Borrows the validated endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.kind {
            ValidatedServiceEndpointKind::HttpsRemote(url) => url.as_str(),
            ValidatedServiceEndpointKind::LoopbackHttp(url) => url.as_str(),
        }
    }
}

impl Display for ValidatedServiceEndpointUrl {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl ValidatedRpcEndpointList {
    /// Admits `3..=16` distinct remote HTTPS RPC endpoints in canonical sorted order (`ST-03`, `ST-08`).
    pub fn try_new(
        params: ValidatedRpcEndpointListConstructorParams,
    ) -> ValidatedRpcEndpointListReturn {
        let min_count = usize::from(MIN_QUORUM_ENDPOINT_COUNT);
        let input_len = params.endpoints.len();
        let dedup: BTreeSet<ValidatedHttpsEndpointUrl> = params.endpoints.into_iter().collect();
        if input_len < min_count || input_len > MAX_QUORUM_RPC_ENDPOINTS || dedup.len() != input_len
        {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                        setting: SettingIdentifier::ChainRpcEndpoints,
                        violation: SettingsConstraintViolationKind::QuorumEndpointListInvalid,
                        expected_domain: Some(SettingValueDomainKind::RpcEndpointList),
                        bound_field: Some(SettingsBoundFieldKind::QuorumEndpointCount),
                    },
                    context: setting_failure_context(SettingIdentifier::ChainRpcEndpoints),
                    unconsumed_single_use_input: None,
                },
            ));
        }
        Ok(Self {
            endpoints: dedup.into_iter().collect(),
        })
    }

    /// Borrows the canonically sorted slice of distinct quorum RPC endpoints.
    #[must_use]
    pub fn endpoints(&self) -> &[ValidatedHttpsEndpointUrl] {
        &self.endpoints
    }

    /// Returns the number of validated quorum RPC endpoints (`3..=16`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Always returns `false` because quorum RPC lists hold at least `3` endpoints.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
}

impl ValidatedTrackerUrlList {
    /// Admits `0..=32` distinct remote HTTPS discovery tracker URLs in canonical sorted order (`ST-03`, `XA-01`).
    pub fn try_new(
        params: ValidatedTrackerUrlListConstructorParams,
    ) -> ValidatedTrackerUrlListReturn {
        let input_len = params.urls.len();
        let dedup: BTreeSet<ValidatedHttpsEndpointUrl> = params.urls.into_iter().collect();
        if input_len > MAX_DISCOVERY_TRACKER_URLS || dedup.len() != input_len {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                        setting: SettingIdentifier::DiscoveryTrackerUrls,
                        violation: SettingsConstraintViolationKind::OutOfBounds,
                        expected_domain: Some(SettingValueDomainKind::TrackerUrlList),
                        bound_field: None,
                    },
                    context: setting_failure_context(SettingIdentifier::DiscoveryTrackerUrls),
                    unconsumed_single_use_input: None,
                },
            ));
        }
        Ok(Self {
            urls: dedup.into_iter().collect(),
        })
    }

    /// Infallibly constructs an empty tracker URL list.
    #[must_use]
    pub const fn empty() -> Self {
        Self { urls: Vec::new() }
    }

    /// Infallibly constructs a single-entry tracker URL list.
    #[must_use]
    pub fn from_single(params: SingleTrackerUrlParams) -> Self {
        Self {
            urls: vec![params.url],
        }
    }

    /// Borrows the canonically sorted slice of distinct tracker URLs.
    #[must_use]
    pub fn urls(&self) -> &[ValidatedHttpsEndpointUrl] {
        &self.urls
    }
}

impl ValidatedScheduleWindowList {
    /// Admits `0..=16` strictly ascending non-overlapping [`SeedingScheduleWindow`] entries (`ST-03`).
    pub fn try_new(
        params: ValidatedScheduleWindowListConstructorParams,
    ) -> ValidatedScheduleWindowListReturn {
        if params.windows.len() > MAX_SEEDING_SCHEDULE_WINDOWS {
            return Err(Self::invalid_schedule_error());
        }
        for pair in params.windows.windows(2) {
            if pair[0].end_minute_of_day() > pair[1].start_minute_of_day() {
                return Err(Self::invalid_schedule_error());
            }
        }
        Ok(Self {
            windows: params.windows,
        })
    }

    fn invalid_schedule_error() -> SettingsCatalogueError {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::SeedingScheduleWindows,
                violation: SettingsConstraintViolationKind::ScheduleWindowCollectionInvalid,
                expected_domain: Some(SettingValueDomainKind::ScheduleWindowList),
                bound_field: None,
            },
            context: setting_failure_context(SettingIdentifier::SeedingScheduleWindows),
            unconsumed_single_use_input: None,
        })
    }

    /// Infallibly constructs an empty seeding schedule window list.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            windows: Vec::new(),
        }
    }

    /// Infallibly constructs a single-window schedule list.
    #[must_use]
    pub fn from_single(params: SingleScheduleWindowParams) -> Self {
        Self {
            windows: vec![params.window],
        }
    }

    /// Borrows the validated strictly ascending schedule windows slice.
    #[must_use]
    pub fn windows(&self) -> &[SeedingScheduleWindow] {
        &self.windows
    }
}

impl ValidatedExplicitFirewallPortRange {
    /// Admits an explicit unprivileged firewall listening port range bounded to `1..=64` ports (`ST-03`).
    pub fn try_new(
        params: ValidatedExplicitFirewallPortRangeConstructorParams,
    ) -> ValidatedExplicitFirewallPortRangeReturn {
        let start = params.start_port.get();
        let end = params.end_port.get();
        let span = end.checked_sub(start).and_then(|diff| diff.checked_add(1));
        if span.is_none_or(|count| count > MAX_EXPLICIT_FIREWALL_PORT_SPAN) {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                        setting: SettingIdentifier::SeedingListeningPortMode,
                        violation: SettingsConstraintViolationKind::OutOfBounds,
                        expected_domain: Some(SettingValueDomainKind::FirewallPortSelection),
                        bound_field: Some(SettingsBoundFieldKind::LoopbackPort),
                    },
                    context: setting_failure_context(SettingIdentifier::SeedingListeningPortMode),
                    unconsumed_single_use_input: None,
                },
            ));
        }
        Ok(Self {
            start_port: params.start_port,
            end_port: params.end_port,
        })
    }

    /// Infallibly constructs a single-port explicit firewall range.
    #[must_use]
    pub const fn from_single_port(params: SingleFirewallPortRangeParams) -> Self {
        Self {
            start_port: params.port,
            end_port: params.port,
        }
    }

    /// Returns the inclusive starting unprivileged port.
    #[must_use]
    pub const fn start_port(self) -> SettingsLoopbackPort {
        self.start_port
    }

    /// Returns the inclusive ending unprivileged port.
    #[must_use]
    pub const fn end_port(self) -> SettingsLoopbackPort {
        self.end_port
    }

    /// Returns the inclusive port count (`1..=64`) using checked saturating arithmetic.
    #[must_use]
    pub const fn port_count(self) -> u16 {
        self.end_port
            .get()
            .saturating_sub(self.start_port.get())
            .saturating_add(1)
    }
}

impl ValidatedFirewallPortSelection {
    /// Projects this selection onto [`FirewallPortSelectionMode`].
    #[must_use]
    pub const fn mode(self) -> FirewallPortSelectionMode {
        match self {
            Self::Random => FirewallPortSelectionMode::Random,
            Self::ExplicitPort { .. } => FirewallPortSelectionMode::ExplicitPort,
            Self::ExplicitRange { .. } => FirewallPortSelectionMode::ExplicitRange,
        }
    }
}
