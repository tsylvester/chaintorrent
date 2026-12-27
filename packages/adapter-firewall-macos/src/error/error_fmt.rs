//! Secret-free, descriptor-only [`Debug`], [`Display`], and [`Error`] implementations for [`MacosFirewallError`], [`MacosFirewallErrorSplit`], and [`MacosFirewallErrorConstructionError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;

use super::interface::{
    MacosFirewallCause, MacosFirewallError, MacosFirewallErrorConstructionError,
    MacosFirewallErrorSplit,
};

fn fmt_cause_summary(cause: &MacosFirewallCause, f: &mut Formatter<'_>) -> std::fmt::Result {
    match cause {
        MacosFirewallCause::ConsentDenied { operation, surface } => write!(
            f,
            "consent_denied(operation={}, surface={})",
            operation.name(),
            surface.name()
        ),
        MacosFirewallCause::PrivilegeRequired {
            operation,
            surface,
            required_scope,
        } => write!(
            f,
            "privilege_required(operation={}, surface={}, required_scope={})",
            operation.name(),
            surface.name(),
            required_scope.name()
        ),
        MacosFirewallCause::AnchorUnavailable {
            operation,
            surface,
            os_status_code,
        } => write!(
            f,
            "anchor_unavailable(operation={}, surface={}, os_status_code={os_status_code:?})",
            operation.name(),
            surface.name()
        ),
        MacosFirewallCause::RuleConflict { operation, surface } => write!(
            f,
            "rule_conflict(operation={}, surface={})",
            operation.name(),
            surface.name()
        ),
        MacosFirewallCause::CallDeadlineElapsed {
            operation,
            surface,
            deadline_millis,
        } => write!(
            f,
            "call_deadline_elapsed(operation={}, surface={}, deadline_millis={deadline_millis})",
            operation.name(),
            surface.name()
        ),
        MacosFirewallCause::BackendCommandRejected {
            operation,
            surface,
            exit_code,
        } => write!(
            f,
            "backend_command_rejected(operation={}, surface={}, exit_code={exit_code:?})",
            operation.name(),
            surface.name()
        ),
        MacosFirewallCause::DeclarationViolation(inner) => {
            write!(f, "declaration_violation({inner})")
        }
        MacosFirewallCause::IdempotencyStoreFault(inner) => {
            write!(f, "idempotency_store_fault({inner})")
        }
    }
}

impl Debug for MacosFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("MacosFirewallError");
        builder
            .field("platform", &MACOS_FIREWALL_DECLARATION_IDENTIFIER.name())
            .field("backend_surface", &self.backend_surface().name())
            .field("failure_kind", &self.failure_kind().name())
            .field("disposition", &self.disposition().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("cause", &self.cause());
        match self.unconsumed_presence_nonce() {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for MacosFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "firewall adapter error [platform={}, backend_surface={}, failure_kind={}, disposition={}, recovery_action={}, unconsumed_presence_nonce=",
            MACOS_FIREWALL_DECLARATION_IDENTIFIER.name(),
            self.backend_surface().name(),
            self.failure_kind().name(),
            self.disposition().name(),
            self.recovery_action().name(),
        )?;
        match self.unconsumed_presence_nonce() {
            Some(nonce) => write!(f, "{nonce}")?,
            None => f.write_str("none")?,
        }
        f.write_str("]: ")?;
        fmt_cause_summary(self.cause(), f)
    }
}

impl Debug for MacosFirewallErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("MacosFirewallErrorSplit");
        builder.field("error_without_presence", &self.error_without_presence);
        match &self.unconsumed_presence_nonce {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for MacosFirewallErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name: _,
            } => write!(
                f,
                "unrecognized macos firewall error identifier name in domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode {
                domain,
                unrecognized_code,
            } => write!(
                f,
                "unrecognized macos firewall error wire code {unrecognized_code} in domain '{}'",
                domain.name()
            ),
            Self::UnconsumedPresenceOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use presence nonce refused on post-custody disposition '{}'",
                disposition.name()
            ),
            Self::UnconsumedPresenceOnReplayedStoreFailure => f.write_str(
                "unconsumed single-use presence nonce refused on replayed idempotency store failure",
            ),
            Self::IncompatibleDispositionForCause {
                failure_kind,
                disposition,
            } => write!(
                f,
                "disposition '{}' is incompatible with macos firewall failure kind '{}'",
                disposition.name(),
                failure_kind.name()
            ),
        }
    }
}

impl Error for MacosFirewallErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
