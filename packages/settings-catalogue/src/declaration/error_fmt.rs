//! Secret-free `std::fmt::Display` and leaf `std::error::Error` implementations for `SettingsDeclarationError` in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface_constants::SettingsDeclarationError;

impl Display for SettingsDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    formatter,
                    "unrecognized canonical identifier spelling for settings declaration domain `{}`",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    formatter,
                    "unrecognized wire code `{wire_code}` for settings declaration domain `{}`",
                    domain.name()
                )
            }
            Self::BoundBelowMinimum {
                field,
                actual,
                min_allowed,
            } => {
                write!(
                    formatter,
                    "settings bound field `{}` value `{actual}` is below minimum `{min_allowed}`",
                    field.name()
                )
            }
            Self::BoundExceedsMaximum {
                field,
                actual,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "settings bound field `{}` value `{actual}` exceeds maximum `{max_allowed}`",
                    field.name()
                )
            }
            Self::ScheduleWindowInvalidOrder {
                start_minute_of_day,
                end_minute_of_day,
            } => {
                write!(
                    formatter,
                    "seeding schedule window start minute `{start_minute_of_day}` must precede end minute `{end_minute_of_day}`"
                )
            }
            Self::ScheduleWindowExceedsDay {
                end_minute_of_day,
                max_minutes,
            } => {
                write!(
                    formatter,
                    "seeding schedule window end minute `{end_minute_of_day}` exceeds `{max_minutes}` minutes per day"
                )
            }
            Self::HedgedDelayExceedsSourceDeadline {
                stage_delay_millis,
                source_deadline_millis,
            } => {
                write!(
                    formatter,
                    "hedged stage delay `{stage_delay_millis}` ms exceeds source deadline `{source_deadline_millis}` ms"
                )
            }
            Self::SwarmPeerLimitExceedsGlobalLimit {
                max_peers_per_swarm,
                max_global_peers,
            } => {
                write!(
                    formatter,
                    "per-swarm peer limit `{max_peers_per_swarm}` exceeds global peer limit `{max_global_peers}`"
                )
            }
            Self::RetryBackoffExceedsAdapterDeadline {
                retry_base_backoff_millis,
                adapter_deadline_millis,
            } => {
                write!(
                    formatter,
                    "retry base backoff `{retry_base_backoff_millis}` ms exceeds adapter deadline `{adapter_deadline_millis}` ms"
                )
            }
        }
    }
}

impl Error for SettingsDeclarationError {}
