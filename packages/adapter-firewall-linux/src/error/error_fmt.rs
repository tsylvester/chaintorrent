//! Secret-free, descriptor-only [`Debug`], [`Display`], [`Error`], and outer [`PartialEq`]/[`Eq`] implementations for [`LinuxFirewallOsDetail`], [`LinuxFirewallError`], [`LinuxFirewallErrorSplit`], and [`LinuxFirewallErrorConstructionError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use firewall_port::declaration::FirewallPresenceNonce;

use super::interface::{
    LinuxFirewallError, LinuxFirewallErrorConstructionError, LinuxFirewallErrorSplit,
    LinuxFirewallErrorState, LinuxFirewallOsDetail,
};

const ADAPTER_CONTEXT: &str = "adapter-firewall-linux";

impl Display for LinuxFirewallOsDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "linux_os_detail(backend={}, operation={}, category={}",
            self.backend.name(),
            self.operation.name(),
            self.category.name(),
        )?;
        if let Some(errno) = self.os_errno {
            write!(f, ", os_errno={errno}")?;
        }
        if let Some(status) = self.exit_status {
            write!(f, ", exit_status={status}")?;
        }
        f.write_str(")")
    }
}

impl Debug for LinuxFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("LinuxFirewallError");
        builder
            .field("adapter", &ADAPTER_CONTEXT)
            .field("member_identifier", &self.member_identifier().name())
            .field("disposition", &self.disposition().name())
            .field("failure_kind", &self.failure_kind().name())
            .field("recovery_action", &self.recovery_action().name());
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { error, .. } => {
                builder.field("inner", error);
            }
            LinuxFirewallErrorState::FirewallDeclarationRefusal { error, .. } => {
                builder.field("inner", error);
            }
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => {
                builder.field("inner", error);
            }
            LinuxFirewallErrorState::PreEffectOsFailure { detail, .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { detail, .. } => {
                builder.field("os_detail", &format_args!("{detail}"));
            }
        }
        match self.unconsumed_presence_nonce() {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for LinuxFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ADAPTER_CONTEXT} ({}) error [disposition={}, failure_kind={}, recovery_action={}, unconsumed_presence_nonce=",
            self.member_identifier().name(),
            self.disposition().name(),
            self.failure_kind().name(),
            self.recovery_action().name(),
        )?;
        match self.unconsumed_presence_nonce() {
            Some(nonce) => write!(f, "{nonce}")?,
            None => f.write_str("none")?,
        }
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { error, .. } => {
                write!(f, "]: {error}")
            }
            LinuxFirewallErrorState::FirewallDeclarationRefusal { error, .. } => {
                write!(f, "]: {error}")
            }
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => {
                write!(f, "]: {error}")
            }
            LinuxFirewallErrorState::PreEffectOsFailure { detail, .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { detail, .. } => {
                write!(f, "]: {detail}")
            }
        }
    }
}

impl Debug for LinuxFirewallErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("LinuxFirewallErrorSplit");
        builder.field("error_without_nonce", &self.error_without_nonce);
        match &self.unconsumed_presence_nonce {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for LinuxFirewallErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (hoisted_presence_nonce=", self.error_without_nonce)?;
        match &self.unconsumed_presence_nonce {
            Some(nonce) => write!(f, "{nonce})")?,
            None => f.write_str("none)")?,
        }
        Ok(())
    }
}

impl Display for LinuxFirewallErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized linux firewall error identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::UnconsumedPresenceOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use presence nonce refused on post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedPresenceOnReplayedStoreFailure => f.write_str(
                "unconsumed single-use presence nonce refused on replayed_failure store error",
            ),
        }
    }
}

impl Error for LinuxFirewallErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Error for LinuxFirewallError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { error, .. } => Some(error),
            LinuxFirewallErrorState::FirewallDeclarationRefusal { error, .. } => Some(error),
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => Some(error),
            LinuxFirewallErrorState::PreEffectOsFailure { .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn presence_nonces_equal(
    left: Option<&FirewallPresenceNonce>,
    right: Option<&FirewallPresenceNonce>,
) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn presence_nonces_equal(
    left: Option<&FirewallPresenceNonce>,
    right: Option<&FirewallPresenceNonce>,
) -> bool {
    left.map(FirewallPresenceNonce::active_form) == right.map(FirewallPresenceNonce::active_form)
}

impl PartialEq for LinuxFirewallError {
    fn eq(&self, other: &Self) -> bool {
        let state_matches = match (&*self.state, &*other.state) {
            (
                LinuxFirewallErrorState::DeclarationRefusal { error: left, .. },
                LinuxFirewallErrorState::DeclarationRefusal { error: right, .. },
            ) => left == right,
            (
                LinuxFirewallErrorState::FirewallDeclarationRefusal { error: left, .. },
                LinuxFirewallErrorState::FirewallDeclarationRefusal { error: right, .. },
            ) => left == right,
            (
                LinuxFirewallErrorState::IdempotencyStoreFailure { error: left, .. },
                LinuxFirewallErrorState::IdempotencyStoreFailure { error: right, .. },
            ) => left == right,
            (
                LinuxFirewallErrorState::PreEffectOsFailure {
                    disposition: left_disp,
                    failure_kind: left_kind,
                    detail: left_detail,
                    ..
                },
                LinuxFirewallErrorState::PreEffectOsFailure {
                    disposition: right_disp,
                    failure_kind: right_kind,
                    detail: right_detail,
                    ..
                },
            ) => left_disp == right_disp && left_kind == right_kind && left_detail == right_detail,
            (
                LinuxFirewallErrorState::PostCustodyOsFailure {
                    disposition: left_disp,
                    failure_kind: left_kind,
                    detail: left_detail,
                },
                LinuxFirewallErrorState::PostCustodyOsFailure {
                    disposition: right_disp,
                    failure_kind: right_kind,
                    detail: right_detail,
                },
            ) => left_disp == right_disp && left_kind == right_kind && left_detail == right_detail,
            (
                LinuxFirewallErrorState::DeclarationRefusal { .. }
                | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. }
                | LinuxFirewallErrorState::IdempotencyStoreFailure { .. }
                | LinuxFirewallErrorState::PreEffectOsFailure { .. }
                | LinuxFirewallErrorState::PostCustodyOsFailure { .. },
                LinuxFirewallErrorState::DeclarationRefusal { .. }
                | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. }
                | LinuxFirewallErrorState::IdempotencyStoreFailure { .. }
                | LinuxFirewallErrorState::PreEffectOsFailure { .. }
                | LinuxFirewallErrorState::PostCustodyOsFailure { .. },
            ) => false,
        };
        state_matches
            && presence_nonces_equal(
                self.unconsumed_presence_nonce(),
                other.unconsumed_presence_nonce(),
            )
    }
}

impl Eq for LinuxFirewallError {}

impl PartialEq for LinuxFirewallErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_nonce == other.error_without_nonce
            && presence_nonces_equal(
                self.unconsumed_presence_nonce.as_ref(),
                other.unconsumed_presence_nonce.as_ref(),
            )
    }
}

impl Eq for LinuxFirewallErrorSplit {}
