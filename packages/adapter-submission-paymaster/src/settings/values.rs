//! Validated data-only value objects (`PaymasterEndpointUrl`, `PaymasterLiabilityBounds`, `PaymasterRetryBackoffPolicy`) for [`super`].

use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_PERIOD_DURATION_SECONDS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS,
};

use super::interface::{
    DEFAULT_HTTPS_PORT, MAX_BACKOFF_MILLIS, MAX_ENDPOINT_HOST_BYTES, MAX_ENDPOINT_URL_BYTES,
    MAX_INITIAL_BACKOFF_MILLIS, MAX_RETRY_ATTEMPTS, MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
    MIN_ENDPOINT_URL_BYTES, MIN_INITIAL_BACKOFF_MILLIS, PaymasterEndpointUrl,
    PaymasterEndpointUrlAdmissionReturn, PaymasterEndpointUrlConstructorParams,
    PaymasterLiabilityBounds, PaymasterLiabilityBoundsAdmissionReturn,
    PaymasterLiabilityBoundsConstructorParams, PaymasterRetryBackoffPolicy,
    PaymasterRetryBackoffPolicyAdmissionReturn, PaymasterRetryBackoffPolicyConstructorParams,
    PaymasterSettingKey, PaymasterSettingsConfigurationRefusal,
};

const HTTPS_SCHEME_PREFIX: &str = "https://";
const MAX_DNS_LABEL_BYTES: usize = 63;

fn parse_decimal_port(port_raw: &str) -> Result<u16, PaymasterSettingsConfigurationRefusal> {
    if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPort);
    }
    let port = port_raw
        .parse::<u16>()
        .map_err(|_| PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPort)?;
    if port == 0 {
        return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPort);
    }
    Ok(port)
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_ENDPOINT_HOST_BYTES {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_valid_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

fn parse_authority(
    authority: &str,
) -> Result<(String, u16), PaymasterSettingsConfigurationRefusal> {
    if authority.is_empty() {
        return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost);
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_inner, remainder)) = after_open.split_once(']') else {
            return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost);
        };
        let bracketed_len = ipv6_inner.len().saturating_add(2);
        if ipv6_inner.is_empty()
            || bracketed_len > MAX_ENDPOINT_HOST_BYTES
            || Ipv6Addr::from_str(ipv6_inner).is_err()
        {
            return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost);
        }
        let port = if remainder.is_empty() {
            DEFAULT_HTTPS_PORT
        } else if let Some(port_raw) = remainder.strip_prefix(':') {
            parse_decimal_port(port_raw)?
        } else {
            return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost);
        };
        return Ok((format!("[{}]", ipv6_inner.to_ascii_lowercase()), port));
    }

    let (host_raw, port) = match authority.split_once(':') {
        Some((h, port_raw)) => (h, parse_decimal_port(port_raw)?),
        None => (authority, DEFAULT_HTTPS_PORT),
    };
    if !is_valid_dns_host(host_raw) {
        return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost);
    }
    Ok((host_raw.to_ascii_lowercase(), port))
}

impl PaymasterEndpointUrl {
    /// Validates and constructs a strictly data-only HTTPS endpoint URL (`RO-01`, `XA-01`, `XA-11`).
    pub fn try_new(
        params: PaymasterEndpointUrlConstructorParams,
    ) -> PaymasterEndpointUrlAdmissionReturn {
        let actual_bytes = params.raw_url.len();
        if !(MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES).contains(&actual_bytes) {
            return Err(
                PaymasterSettingsConfigurationRefusal::EndpointUrlLengthOutOfBounds {
                    actual_bytes,
                    min_bytes: MIN_ENDPOINT_URL_BYTES,
                    max_bytes: MAX_ENDPOINT_URL_BYTES,
                },
            );
        }
        let Some(after_scheme) = params.raw_url.strip_prefix(HTTPS_SCHEME_PREFIX) else {
            return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlRequiresHttpsScheme);
        };
        if params.raw_url.chars().any(|ch| {
            ch.is_whitespace() || ch.is_control() || matches!(ch, '@' | '?' | '#') || !ch.is_ascii()
        }) {
            return Err(
                PaymasterSettingsConfigurationRefusal::EndpointUrlContainsForbiddenComponent,
            );
        }

        let (authority, path_str) = match after_scheme.find('/') {
            Some(slash_idx) => after_scheme.split_at(slash_idx),
            None => (after_scheme, ""),
        };
        let (host, port) = parse_authority(authority)?;
        if !path_str.is_empty() {
            if !path_str.bytes().all(is_valid_path_byte) {
                return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPath);
            }
            if path_str.split('/').any(|segment| segment == "..") {
                return Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPath);
            }
        }
        let normalized_url = if port == DEFAULT_HTTPS_PORT {
            format!("{HTTPS_SCHEME_PREFIX}{host}{path_str}")
        } else {
            format!("{HTTPS_SCHEME_PREFIX}{host}:{port}{path_str}")
        };

        Ok(Self {
            normalized_url,
            host,
            port,
            path: path_str.to_owned(),
        })
    }

    /// Returns the normalized HTTPS URL string.
    pub fn as_str(&self) -> &str {
        &self.normalized_url
    }

    /// Returns the validated lowercase DNS host or bracketed IPv6 literal.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated destination port (`DEFAULT_HTTPS_PORT` when omitted).
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the validated optional slash-prefixed path (or `""` when omitted).
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for PaymasterEndpointUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.normalized_url)
    }
}

pub(super) const fn checked_nominal_identity_exposure_units(
    max_intents: u32,
    max_units_per_intent: u64,
) -> Result<u64, PaymasterSettingsConfigurationRefusal> {
    let intents_u64 = u64::from_be_bytes([
        0,
        0,
        0,
        0,
        max_intents.to_be_bytes()[0],
        max_intents.to_be_bytes()[1],
        max_intents.to_be_bytes()[2],
        max_intents.to_be_bytes()[3],
    ]);
    match intents_u64.checked_mul(max_units_per_intent) {
        Some(product) => Ok(product),
        None => Err(
            PaymasterSettingsConfigurationRefusal::LiabilityExposureOverflow {
                max_intents,
                max_units_per_intent,
            },
        ),
    }
}

impl PaymasterLiabilityBounds {
    /// Validates and constructs `LC-10` checked-arithmetic sponsorship liability bounds.
    pub fn try_new(
        params: PaymasterLiabilityBoundsConstructorParams,
    ) -> PaymasterLiabilityBoundsAdmissionReturn {
        if !(MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS).contains(&params.max_sponsor_units_per_intent) {
            return Err(
                PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                    field: PaymasterSettingKey::MaxSponsorUnitsPerIntent,
                    actual_units: params.max_sponsor_units_per_intent,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: MAX_SPONSOR_UNITS,
                },
            );
        }
        if !(MIN_SPONSOR_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
            .contains(&params.max_sponsor_units_per_identity_window)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                    field: PaymasterSettingKey::MaxSponsorUnitsPerIdentityWindow,
                    actual_units: params.max_sponsor_units_per_identity_window,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: MAX_QUOTA_ALLOWANCE_UNITS,
                },
            );
        }
        if !(MIN_SPONSOR_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
            .contains(&params.max_global_sponsor_units_per_window)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                    field: PaymasterSettingKey::MaxGlobalSponsorUnitsPerWindow,
                    actual_units: params.max_global_sponsor_units_per_window,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: MAX_QUOTA_ALLOWANCE_UNITS,
                },
            );
        }
        if params.max_sponsor_units_per_identity_window < params.max_sponsor_units_per_intent {
            return Err(
                PaymasterSettingsConfigurationRefusal::IdentityWindowLimitBelowIntentLimit {
                    intent_limit_units: params.max_sponsor_units_per_intent,
                    identity_window_limit_units: params.max_sponsor_units_per_identity_window,
                },
            );
        }
        if params.max_global_sponsor_units_per_window < params.max_sponsor_units_per_identity_window
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::GlobalWindowLimitBelowIdentityLimit {
                    identity_window_limit_units: params.max_sponsor_units_per_identity_window,
                    global_window_limit_units: params.max_global_sponsor_units_per_window,
                },
            );
        }
        if !(MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS)
            .contains(&params.liability_window_seconds)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::LiabilityWindowDurationOutOfBounds {
                    actual_seconds: params.liability_window_seconds,
                    min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
                    max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
                },
            );
        }
        if !(1_u32..=MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW)
            .contains(&params.max_sponsored_intents_per_identity_window)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::MaxIntentsPerIdentityWindowOutOfBounds {
                    actual_count: params.max_sponsored_intents_per_identity_window,
                    min_count: 1_u32,
                    max_count: MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
                },
            );
        }
        let max_nominal_identity_exposure_units = checked_nominal_identity_exposure_units(
            params.max_sponsored_intents_per_identity_window,
            params.max_sponsor_units_per_intent,
        )?;

        Ok(Self {
            max_sponsor_units_per_intent: params.max_sponsor_units_per_intent,
            max_sponsor_units_per_identity_window: params.max_sponsor_units_per_identity_window,
            max_global_sponsor_units_per_window: params.max_global_sponsor_units_per_window,
            liability_window_seconds: params.liability_window_seconds,
            max_sponsored_intents_per_identity_window: params
                .max_sponsored_intents_per_identity_window,
            max_nominal_identity_exposure_units,
        })
    }

    /// Returns the maximum sponsor units per intent.
    pub const fn max_sponsor_units_per_intent(self) -> u64 {
        self.max_sponsor_units_per_intent
    }

    /// Returns the maximum sponsor units per identity accounting window.
    pub const fn max_sponsor_units_per_identity_window(self) -> u64 {
        self.max_sponsor_units_per_identity_window
    }

    /// Returns the maximum global sponsor units per accounting window.
    pub const fn max_global_sponsor_units_per_window(self) -> u64 {
        self.max_global_sponsor_units_per_window
    }

    /// Returns the accounting window duration in seconds.
    pub const fn liability_window_seconds(self) -> u64 {
        self.liability_window_seconds
    }

    /// Returns the maximum sponsored intents per identity accounting window.
    pub const fn max_sponsored_intents_per_identity_window(self) -> u32 {
        self.max_sponsored_intents_per_identity_window
    }

    /// Returns the pre-checked product `max_sponsored_intents_per_identity_window * max_sponsor_units_per_intent`.
    pub const fn max_nominal_identity_exposure_units(self) -> u64 {
        self.max_nominal_identity_exposure_units
    }
}

impl PaymasterRetryBackoffPolicy {
    /// Validates and constructs bounded call-deadline and exponential retry-backoff settings (`XA-01`, `RO-01`).
    pub fn try_new(
        params: PaymasterRetryBackoffPolicyConstructorParams,
    ) -> PaymasterRetryBackoffPolicyAdmissionReturn {
        if !(MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::CallDeadlineOutOfBounds {
                    actual_millis: params.call_deadline_millis,
                    min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
                    max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
                },
            );
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(
                PaymasterSettingsConfigurationRefusal::MaxRetryAttemptsOutOfBounds {
                    actual_attempts: params.max_retry_attempts,
                    max_attempts: MAX_RETRY_ATTEMPTS,
                },
            );
        }
        if !(MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS)
            .contains(&params.initial_backoff_millis)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::InitialBackoffOutOfBounds {
                    actual_millis: params.initial_backoff_millis,
                    min_millis: MIN_INITIAL_BACKOFF_MILLIS,
                    max_millis: MAX_INITIAL_BACKOFF_MILLIS,
                },
            );
        }
        if !(MIN_INITIAL_BACKOFF_MILLIS..=MAX_BACKOFF_MILLIS).contains(&params.max_backoff_millis) {
            return Err(
                PaymasterSettingsConfigurationRefusal::MaxBackoffOutOfBounds {
                    actual_millis: params.max_backoff_millis,
                    min_millis: MIN_INITIAL_BACKOFF_MILLIS,
                    max_millis: MAX_BACKOFF_MILLIS,
                },
            );
        }
        if params.max_backoff_millis < params.initial_backoff_millis {
            return Err(
                PaymasterSettingsConfigurationRefusal::MaxBackoffBelowInitialBackoff {
                    initial_millis: params.initial_backoff_millis,
                    max_millis: params.max_backoff_millis,
                },
            );
        }
        if params.max_backoff_millis > params.call_deadline_millis {
            return Err(
                PaymasterSettingsConfigurationRefusal::MaxBackoffExceedsCallDeadline {
                    max_backoff_millis: params.max_backoff_millis,
                    call_deadline_millis: params.call_deadline_millis,
                },
            );
        }
        Ok(Self {
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            initial_backoff_millis: params.initial_backoff_millis,
            max_backoff_millis: params.max_backoff_millis,
        })
    }

    /// Returns the bounded call deadline in milliseconds.
    pub const fn call_deadline_millis(self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the bounded maximum retry attempts.
    pub const fn max_retry_attempts(self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the initial exponential backoff delay in milliseconds.
    pub const fn initial_backoff_millis(self) -> u64 {
        self.initial_backoff_millis
    }

    /// Returns the maximum exponential backoff delay in milliseconds.
    pub const fn max_backoff_millis(self) -> u64 {
        self.max_backoff_millis
    }

    /// Computes bounded exponential backoff `min(initial_backoff_millis * 2^retry_index, max_backoff_millis)`, returning `None` when `retry_index >= max_retry_attempts`.
    pub const fn backoff_delay_millis_for_attempt(self, retry_index: u8) -> Option<u64> {
        if retry_index >= self.max_retry_attempts {
            return None;
        }
        let shift = u32::from_be_bytes([0, 0, 0, retry_index]);
        let Some(factor) = 1_u64.checked_shl(shift) else {
            return Some(self.max_backoff_millis);
        };
        let Some(scaled) = self.initial_backoff_millis.checked_mul(factor) else {
            return Some(self.max_backoff_millis);
        };
        if scaled > self.max_backoff_millis {
            Some(self.max_backoff_millis)
        } else {
            Some(scaled)
        }
    }
}
