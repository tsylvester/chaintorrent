//! Secret-free uniquely owned thread-safe [`OwnedSeedHostSettingsError`] pre-fold configuration refusal enum for [`super`].

use std::fmt;

use seed_host_port::declaration::SeedHostDeclarationError;

use super::interface::{
    OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsField, ScheduleDayOfWeek,
};

/// Distinct pre-fold configuration refusal for [`super`], separate from runtime `SeedHostError` and `OwnedSeedHostError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedSeedHostSettingsError {
    /// Upstream [`SeedHostDeclarationError`] surfaced unchanged via [`std::error::Error::source`].
    Declaration(SeedHostDeclarationError),
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: OwnedSeedHostSettingsDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that rejected `wire_code`.
        domain: OwnedSeedHostSettingsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Untrusted JSON document exceeded [`super::MAX_SETTINGS_JSON_DEPTH`].
    DocumentDepthExceedsMaximum {
        /// Observed nesting depth.
        actual_depth: usize,
        /// Maximum permitted nesting depth.
        max_depth: usize,
    },
    /// Untrusted JSON document exceeded [`super::MAX_SETTINGS_JSON_NODES`].
    DocumentNodeCountExceedsMaximum {
        /// Observed visited node count.
        actual_nodes: usize,
        /// Maximum permitted node count.
        max_nodes: usize,
    },
    /// Untrusted JSON document contained a string exceeding [`super::MAX_SETTINGS_STRING_BYTES`].
    DocumentStringExceedsMaximum {
        /// Observed UTF-8 byte length.
        actual_bytes: usize,
        /// Maximum permitted string byte length.
        max_bytes: usize,
    },
    /// Untrusted JSON document contained an array exceeding [`super::MAX_SETTINGS_ARRAY_LEN`].
    DocumentArrayExceedsMaximum {
        /// Observed array length.
        actual_len: usize,
        /// Maximum permitted array length.
        max_len: usize,
    },
    /// Root JSON configuration document was not a JSON object.
    RootDocumentNotObject,
    /// Root or nested configuration object carried an undeclared key.
    UnknownConfigurationKey {
        /// Undeclared JSON object key encountered.
        key: String,
    },
    /// Configuration object omitted a required field.
    MissingRequiredField {
        /// Missing required configuration field.
        field: OwnedSeedHostSettingsField,
    },
    /// Configuration field carried an unexpected JSON value type or out-of-range integer width.
    UnexpectedFieldType {
        /// Configuration field whose value type was rejected.
        field: OwnedSeedHostSettingsField,
    },
    /// Closed-set array in `authority_scope` contained a duplicate element.
    DuplicateScopeSetElement {
        /// Scope set field containing a duplicate entry.
        field: OwnedSeedHostSettingsField,
    },
    /// Ciphertext store root path was empty.
    EmptyStoreRootPath,
    /// Ciphertext store root path exceeded [`super::MAX_SETTINGS_STRING_BYTES`].
    StoreRootPathExceedsMaximum {
        /// Observed UTF-8 byte length.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
    /// Ciphertext store root path contained NUL, an ASCII control character, or leading/trailing ASCII whitespace.
    StoreRootPathContainsForbiddenCharacter,
    /// Ciphertext store root path contained a `..` parent-directory traversal segment.
    StoreRootPathContainsParentTraversal,
    /// [`super::BandwidthLimitMode::Unlimited`] was paired with `Some(unexpected_bytes_per_sec)`.
    UnboundedBandwidthCarriesRateLimit {
        /// Upload or download bandwidth field carrying the contradictory rate.
        field: OwnedSeedHostSettingsField,
        /// Unexpected byte-per-second ceiling supplied under `Unlimited`.
        unexpected_bytes_per_sec: u64,
    },
    /// [`super::BandwidthLimitMode::BoundedBytesPerSec`] omitted `bytes_per_sec` or supplied a value outside declared bounds.
    BandwidthRateOutOfBounds {
        /// Upload or download bandwidth field whose rate was rejected.
        field: OwnedSeedHostSettingsField,
        /// Supplied byte-per-second value, if any.
        actual_bytes_per_sec: Option<u64>,
        /// Minimum permitted rate ([`super::MIN_BANDWIDTH_BYTES_PER_SEC`]).
        min_bytes_per_sec: u64,
        /// Maximum permitted rate ([`super::MAX_BANDWIDTH_BYTES_PER_SEC`]).
        max_bytes_per_sec: u64,
    },
    /// [`super::IdleCpuLimitMode::Unlimited`] was paired with `Some(unexpected_percent)`.
    UnboundedIdleCpuCarriesPercentLimit {
        /// Unexpected percentage ceiling supplied under `Unlimited`.
        unexpected_percent: u8,
    },
    /// [`super::IdleCpuLimitMode::BoundedPercent`] omitted `max_percent` or supplied a value outside declared bounds.
    IdleCpuPercentOutOfBounds {
        /// Supplied percentage ceiling, if any.
        actual_percent: Option<u8>,
        /// Minimum permitted percentage ([`super::MIN_IDLE_CPU_PERCENT`]).
        min_percent: u8,
        /// Maximum permitted percentage ([`super::MAX_IDLE_CPU_PERCENT`]).
        max_percent: u8,
    },
    /// `schedule_windows` array exceeded [`super::MAX_SCHEDULE_WINDOWS`].
    ScheduleWindowCountExceedsMaximum {
        /// Observed schedule window count.
        actual_count: usize,
        /// Maximum permitted schedule window count.
        max_count: usize,
    },
    /// Seeding schedule window carried an empty `days` set.
    EmptyScheduleWindowDays,
    /// Seeding schedule window `schedule_days` array contained a duplicate weekday.
    DuplicateScheduleWindowDay {
        /// Duplicated weekday entry.
        day: ScheduleDayOfWeek,
    },
    /// Seeding schedule window carried an empty or out-of-day UTC minute interval.
    InvalidScheduleWindowRange {
        /// Supplied start minute in UTC.
        start_minute_utc: u16,
        /// Supplied end minute in UTC.
        end_minute_utc: u16,
        /// Maximum exclusive minute bound ([`super::MINUTES_PER_DAY`]).
        minutes_per_day: u16,
    },
    /// `call_deadline_millis` fell outside `[MIN_CALL_DEADLINE_MILLIS, MAX_CALL_DEADLINE_MILLIS]`.
    CallDeadlineOutOfBounds {
        /// Supplied call deadline in milliseconds.
        actual_millis: u64,
        /// Minimum permitted call deadline ([`super::MIN_CALL_DEADLINE_MILLIS`]).
        min_millis: u64,
        /// Maximum permitted call deadline ([`super::MAX_CALL_DEADLINE_MILLIS`]).
        max_millis: u64,
    },
    /// Requested `authority_scope` widened the composition root's granted `holder_authority_scope`.
    AuthorityScopeWidensGrantedCeiling,
    /// Requested `capacity_quota` exceeded the effective `authority_scope.max_capacity_quota()`.
    CapacityQuotaExceedsAuthorityCeiling,
}

impl fmt::Display for OwnedSeedHostSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "seed-host declaration error: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown owned seed-host settings {domain} identifier spelling: {unrecognized_name}"
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unknown owned seed-host settings {domain} wire code: {wire_code}"
                )
            }
            Self::DocumentDepthExceedsMaximum {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "settings JSON nesting depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::DocumentNodeCountExceedsMaximum {
                actual_nodes,
                max_nodes,
            } => write!(
                f,
                "settings JSON node count {actual_nodes} exceeds maximum {max_nodes}"
            ),
            Self::DocumentStringExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "settings JSON string byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DocumentArrayExceedsMaximum {
                actual_len,
                max_len,
            } => write!(
                f,
                "settings JSON array length {actual_len} exceeds maximum {max_len}"
            ),
            Self::RootDocumentNotObject => {
                f.write_str("owned seed-host settings root JSON document must be an object")
            }
            Self::UnknownConfigurationKey { key } => {
                write!(
                    f,
                    "unknown owned seed-host settings configuration key: {key}"
                )
            }
            Self::MissingRequiredField { field } => {
                write!(
                    f,
                    "missing required owned seed-host settings field: {field}"
                )
            }
            Self::UnexpectedFieldType { field } => {
                write!(
                    f,
                    "unexpected JSON type for owned seed-host settings field: {field}"
                )
            }
            Self::DuplicateScopeSetElement { field } => {
                write!(f, "duplicate element in authority scope field: {field}")
            }
            Self::EmptyStoreRootPath => f.write_str("ciphertext_store_root path must not be empty"),
            Self::StoreRootPathExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "ciphertext_store_root byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::StoreRootPathContainsForbiddenCharacter => f.write_str(
                "ciphertext_store_root contains NUL, control character, or edge whitespace",
            ),
            Self::StoreRootPathContainsParentTraversal => {
                f.write_str("ciphertext_store_root contains a parent-directory traversal segment")
            }
            Self::UnboundedBandwidthCarriesRateLimit {
                field,
                unexpected_bytes_per_sec,
            } => write!(
                f,
                "{field} is unlimited but carried bytes_per_sec={unexpected_bytes_per_sec}"
            ),
            Self::BandwidthRateOutOfBounds {
                field,
                actual_bytes_per_sec,
                min_bytes_per_sec,
                max_bytes_per_sec,
            } => write!(
                f,
                "{field} rate {actual_bytes_per_sec:?} outside [{min_bytes_per_sec}, {max_bytes_per_sec}]"
            ),
            Self::UnboundedIdleCpuCarriesPercentLimit { unexpected_percent } => write!(
                f,
                "idle_cpu_limit is unlimited but carried max_percent={unexpected_percent}"
            ),
            Self::IdleCpuPercentOutOfBounds {
                actual_percent,
                min_percent,
                max_percent,
            } => write!(
                f,
                "idle_cpu_limit percent {actual_percent:?} outside [{min_percent}, {max_percent}]"
            ),
            Self::ScheduleWindowCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "schedule_windows count {actual_count} exceeds maximum {max_count}"
            ),
            Self::EmptyScheduleWindowDays => {
                f.write_str("seeding schedule window must cover at least one weekday")
            }
            Self::DuplicateScheduleWindowDay { day } => {
                write!(f, "duplicate weekday in seeding schedule window: {day}")
            }
            Self::InvalidScheduleWindowRange {
                start_minute_utc,
                end_minute_utc,
                minutes_per_day,
            } => write!(
                f,
                "invalid UTC schedule window [{start_minute_utc}, {end_minute_utc}) for minutes_per_day={minutes_per_day}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call_deadline_millis {actual_millis} outside [{min_millis}, {max_millis}]"
            ),
            Self::AuthorityScopeWidensGrantedCeiling => {
                f.write_str("configured authority_scope widens granted holder_authority_scope")
            }
            Self::CapacityQuotaExceedsAuthorityCeiling => {
                f.write_str("configured capacity_quota exceeds effective authority scope ceiling")
            }
        }
    }
}

impl std::error::Error for OwnedSeedHostSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DocumentDepthExceedsMaximum { .. }
            | Self::DocumentNodeCountExceedsMaximum { .. }
            | Self::DocumentStringExceedsMaximum { .. }
            | Self::DocumentArrayExceedsMaximum { .. }
            | Self::RootDocumentNotObject
            | Self::UnknownConfigurationKey { .. }
            | Self::MissingRequiredField { .. }
            | Self::UnexpectedFieldType { .. }
            | Self::DuplicateScopeSetElement { .. }
            | Self::EmptyStoreRootPath
            | Self::StoreRootPathExceedsMaximum { .. }
            | Self::StoreRootPathContainsForbiddenCharacter
            | Self::StoreRootPathContainsParentTraversal
            | Self::UnboundedBandwidthCarriesRateLimit { .. }
            | Self::BandwidthRateOutOfBounds { .. }
            | Self::UnboundedIdleCpuCarriesPercentLimit { .. }
            | Self::IdleCpuPercentOutOfBounds { .. }
            | Self::ScheduleWindowCountExceedsMaximum { .. }
            | Self::EmptyScheduleWindowDays
            | Self::DuplicateScheduleWindowDay { .. }
            | Self::InvalidScheduleWindowRange { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::AuthorityScopeWidensGrantedCeiling
            | Self::CapacityQuotaExceedsAuthorityCeiling => None,
        }
    }
}
