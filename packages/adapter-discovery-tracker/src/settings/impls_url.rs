//! Bounded manual ASCII URL parsing and accessors for [`TrackerEndpointUrl`] in [`super`].

use std::net::Ipv6Addr;

use super::interface::{
    MAX_SETTINGS_STRING_BYTES, TrackerDiscoverySettingsRefusal, TrackerEndpointScheme,
    TrackerEndpointUrl,
};

fn is_valid_ascii_scheme_token(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn parse_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn is_valid_ascii_hostname_or_ipv4(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    true
}

fn is_valid_url_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }
    let mut idx = 0_usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%' {
            let Some(&hi) = bytes.get(idx.saturating_add(1)) else {
                return false;
            };
            let Some(&lo) = bytes.get(idx.saturating_add(2)) else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
            idx = idx.saturating_add(3);
            continue;
        }
        if !(byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'/' | b'-'
                    | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'+'
                    | b'='
                    | b','
                    | b';'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
            ))
        {
            return false;
        }
        idx = idx.saturating_add(1);
    }
    true
}

fn parse_authority(authority: &str, scheme: TrackerEndpointScheme) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_raw, port_part) = after_open.split_once(']')?;
        if ipv6_raw.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port = if port_part.is_empty() {
            scheme.default_port()?
        } else {
            let port_str = port_part.strip_prefix(':')?;
            parse_nonzero_port(port_str)?
        };
        return Some((ipv6_raw.to_ascii_lowercase(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return None;
    }

    if let Some((host_raw, port_str)) = authority.split_once(':') {
        if !is_valid_ascii_hostname_or_ipv4(host_raw) {
            return None;
        }
        let port = parse_nonzero_port(port_str)?;
        return Some((host_raw.to_ascii_lowercase(), port));
    }

    if !is_valid_ascii_hostname_or_ipv4(authority) {
        return None;
    }
    let port = scheme.default_port()?;
    Some((authority.to_ascii_lowercase(), port))
}

impl TrackerEndpointUrl {
    /// Parses and validates an `http://` or `udp://` tracker endpoint URL at `index` using bounded
    /// manual ASCII URL parsing, refusing unsupported schemes (including `https://`) with
    /// `UnsupportedTrackerScheme` and malformed URLs with `InvalidTrackerUrl`.
    pub fn try_from_url(url: &str, index: usize) -> Result<Self, TrackerDiscoverySettingsRefusal> {
        let invalid = || TrackerDiscoverySettingsRefusal::InvalidTrackerUrl {
            index,
            url: url.to_owned(),
        };

        if url.is_empty()
            || url.len() > MAX_SETTINGS_STRING_BYTES
            || !url.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(invalid());
        }

        let Some((scheme_raw, remainder)) = url.split_once("://") else {
            return Err(invalid());
        };
        if !is_valid_ascii_scheme_token(scheme_raw) {
            return Err(invalid());
        }

        let lower_scheme = scheme_raw.to_ascii_lowercase();
        let scheme = TrackerEndpointScheme::try_from_name(&lower_scheme).map_err(|_| {
            TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
                index,
                url: url.to_owned(),
                scheme: lower_scheme,
            }
        })?;

        if remainder
            .bytes()
            .any(|byte| matches!(byte, b'@' | b'?' | b'#' | b'\\'))
        {
            return Err(invalid());
        }

        let (authority, raw_path) = match remainder.find('/') {
            Some(slash_pos) => {
                let Some(auth) = remainder.get(..slash_pos) else {
                    return Err(invalid());
                };
                let Some(path) = remainder.get(slash_pos..) else {
                    return Err(invalid());
                };
                (auth, path)
            }
            None => (remainder, ""),
        };

        let Some((host, port)) = parse_authority(authority, scheme) else {
            return Err(invalid());
        };

        let path = if raw_path.is_empty() {
            match scheme {
                TrackerEndpointScheme::Http => "/announce".to_owned(),
                TrackerEndpointScheme::Udp => String::new(),
            }
        } else {
            if !is_valid_url_path(raw_path) {
                return Err(invalid());
            }
            raw_path.to_owned()
        };

        Ok(Self {
            scheme,
            host,
            port,
            path,
        })
    }

    /// Returns the admitted tracker transport scheme (`Http` or `Udp`).
    #[must_use]
    pub const fn scheme(&self) -> TrackerEndpointScheme {
        self.scheme
    }

    /// Returns the validated lowercase ASCII hostname, IPv4 literal, or bracket-stripped IPv6 literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated nonzero TCP/UDP port (`1..=65_535`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the validated ASCII path (`"/..."` for HTTP; `""` or `"/..."` for UDP).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Formats the canonical normalized tracker URL (`scheme://host:portpath` or `scheme://[ipv6]:portpath`).
    #[must_use]
    pub fn canonical_url(&self) -> String {
        if self.host.contains(':') {
            format!(
                "{}://[{}]:{}{}",
                self.scheme.name(),
                self.host,
                self.port,
                self.path
            )
        } else {
            format!(
                "{}://{}:{}{}",
                self.scheme.name(),
                self.host,
                self.port,
                self.path
            )
        }
    }
}
