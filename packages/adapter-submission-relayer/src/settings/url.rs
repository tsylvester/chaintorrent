//! Strictly data-only `https://` relayer endpoint URL validation and normalization for [`super`] without external HTTP/URL crates.

use std::fmt::{Display, Formatter, Result as FmtResult};
use std::net::Ipv6Addr;

use super::interface::{
    MAX_RELAYER_ENDPOINT_URL_BYTES, MIN_RELAYER_ENDPOINT_URL_BYTES, RelayerEndpointUrl,
    RelayerEndpointUrlAdmissionReturn, RelayerEndpointUrlConstructorParams,
    RelayerSubmissionSettingsError,
};

const HTTPS_SCHEME_PREFIX: &str = "https://";
const MAX_DNS_HOSTNAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

fn parse_optional_port(port_str: &str) -> Result<u16, RelayerSubmissionSettingsError> {
    if port_str.is_empty() || port_str.starts_with('0') {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidPort);
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidPort);
    }
    let parsed = port_str
        .parse::<u16>()
        .map_err(|_| RelayerSubmissionSettingsError::EndpointUrlInvalidPort)?;
    if parsed == 0 {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidPort);
    }
    Ok(parsed)
}

fn validate_dns_hostname(host: &str) -> Result<(), RelayerSubmissionSettingsError> {
    if host.is_empty() || host.len() > MAX_DNS_HOSTNAME_BYTES {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
        }
    }
    Ok(())
}

fn parse_authority(
    authority: &str,
) -> Result<(String, Option<u16>), RelayerSubmissionSettingsError> {
    if authority.is_empty() {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
    }
    if authority.contains('@') {
        return Err(RelayerSubmissionSettingsError::EndpointUrlContainsUserinfo);
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
        };
        let ipv6_inner = &after_open[..close_idx];
        let rest_start = close_idx
            .checked_add(1)
            .ok_or(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority)?;
        let rest = &after_open[rest_start..];
        let parsed_ipv6 = ipv6_inner
            .parse::<Ipv6Addr>()
            .map_err(|_| RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority)?;
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_optional_port(port_str)?)
        } else {
            return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
        };
        return Ok((format!("[{parsed_ipv6}]"), port));
    }
    let mut colon_split = authority.split(':');
    let host_part = colon_split
        .next()
        .ok_or(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority)?;
    let port_part = colon_split.next();
    if colon_split.next().is_some() {
        return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority);
    }
    validate_dns_hostname(host_part)?;
    let port = match port_part {
        Some(raw_port) => Some(parse_optional_port(raw_port)?),
        None => None,
    };
    Ok((host_part.to_ascii_lowercase(), port))
}

impl RelayerEndpointUrl {
    /// Validates and normalizes an untrusted `https://` relayer endpoint URL (`XA-01`, `XA-11`).
    pub fn try_new(
        params: RelayerEndpointUrlConstructorParams,
    ) -> RelayerEndpointUrlAdmissionReturn {
        let raw = params.raw_url;
        if !(MIN_RELAYER_ENDPOINT_URL_BYTES..=MAX_RELAYER_ENDPOINT_URL_BYTES).contains(&raw.len()) {
            return Err(
                RelayerSubmissionSettingsError::EndpointUrlLengthOutOfBounds {
                    actual_bytes: raw.len(),
                    min_bytes: MIN_RELAYER_ENDPOINT_URL_BYTES,
                    max_bytes: MAX_RELAYER_ENDPOINT_URL_BYTES,
                },
            );
        }
        let Some(after_scheme) = raw.strip_prefix(HTTPS_SCHEME_PREFIX) else {
            return Err(RelayerSubmissionSettingsError::EndpointUrlRequiresHttpsScheme);
        };
        if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(RelayerSubmissionSettingsError::EndpointUrlContainsForbiddenCharacter);
        }
        if after_scheme.contains('?') || after_scheme.contains('#') {
            return Err(RelayerSubmissionSettingsError::EndpointUrlContainsQueryOrFragment);
        }
        let (authority, raw_path) = match after_scheme.find('/') {
            Some(slash_idx) => (&after_scheme[..slash_idx], &after_scheme[slash_idx..]),
            None => (after_scheme, "/"),
        };
        let (host, port) = parse_authority(authority)?;
        for segment in raw_path.split('/') {
            if segment == "." || segment == ".." {
                return Err(RelayerSubmissionSettingsError::EndpointUrlInvalidPathTraversal);
            }
        }
        let path = raw_path.to_owned();
        let url = match port {
            Some(p) => format!("{HTTPS_SCHEME_PREFIX}{host}:{p}{path}"),
            None => format!("{HTTPS_SCHEME_PREFIX}{host}{path}"),
        };
        Ok(Self {
            url,
            host,
            port,
            path,
        })
    }

    /// Returns the normalized `https://` endpoint URL string.
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// Returns the normalized lowercase hostname (or bracketed IPv6 literal).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the optional explicit decimal port in `1..=65_535`.
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Returns the validated non-traversal URL path (defaulting to `"/"`).
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Display for RelayerEndpointUrl {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(&self.url)
    }
}
