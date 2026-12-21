//! Secret-free, descriptor-only [`Debug`], [`Display`], and [`Error`] implementations for [`FirewallRefusalDetail`], [`FirewallError`], and [`FirewallErrorConstructionError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    FirewallError, FirewallErrorConstructionError, FirewallErrorState, FirewallRefusalDetail,
};

const FIREWALL_CAPABILITY_CONTEXT: &str = "firewall_port";

impl Display for FirewallRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                write!(f, "{}(slot={})", self.kind().name(), slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.kind().name(),
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                let observation = outcome.observation();
                write!(
                    f,
                    "{}(version={}, fencing_token={}, settled_at_unix_millis={}, fact_kind={}, observed_at_unix_millis={}, fact_bytes={})",
                    self.kind().name(),
                    outcome.record_version().name(),
                    outcome.fencing_token().sequence(),
                    outcome.settled_at_unix_millis(),
                    observation.fact_kind().name(),
                    observation.observed_at_unix_millis(),
                    observation.observed_fact_bytes().len(),
                )
            }
            Self::LiveLeaseConflict => f.write_str(self.kind().name()),
            Self::KeyPayloadMismatch => f.write_str(self.kind().name()),
            Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}

impl Debug for FirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("FirewallError");
        builder
            .field("capability", &FIREWALL_CAPABILITY_CONTEXT)
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name());
        match &*self.state {
            FirewallErrorState::PreEffectMember { member_source, .. }
            | FirewallErrorState::PostCustodyMember { member_source, .. } => {
                builder.field("cause", member_source);
            }
            FirewallErrorState::PreEffectRefusal { detail, .. }
            | FirewallErrorState::PostCustodyRefusal { detail, .. }
            | FirewallErrorState::ReplayedFailure { detail, .. } => {
                builder.field("cause", &format_args!("{detail}"));
            }
        }
        builder.field("recovery_action", &self.recovery_action().name());
        match self.unconsumed_presence_nonce() {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for FirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{FIREWALL_CAPABILITY_CONTEXT} error [disposition={}, cause_kind={}, recovery_action={}, unconsumed_presence_nonce=",
            self.disposition().name(),
            self.cause_kind().name(),
            self.recovery_action().name(),
        )?;
        match self.unconsumed_presence_nonce() {
            Some(nonce) => write!(f, "{nonce}")?,
            None => f.write_str("none")?,
        }
        match &*self.state {
            FirewallErrorState::PreEffectMember { member_source, .. }
            | FirewallErrorState::PostCustodyMember { member_source, .. } => {
                write!(f, "]: {member_source}")
            }
            FirewallErrorState::PreEffectRefusal { detail, .. }
            | FirewallErrorState::PostCustodyRefusal { detail, .. }
            | FirewallErrorState::ReplayedFailure { detail, .. } => {
                write!(f, "]: {detail}")
            }
        }
    }
}

impl Display for FirewallErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized firewall error identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::UnconsumedPresenceOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use presence nonce refused on post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedPresenceOnReplayedFailure => {
                f.write_str("unconsumed single-use presence nonce refused on replayed_failure")
            }
        }
    }
}

impl Error for FirewallErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
