//! Secret-free, descriptor-only [`Debug`], [`Display`], and [`Error`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    WindowsFirewallComHresult, WindowsFirewallError, WindowsFirewallErrorCause,
    WindowsFirewallErrorConstructionError, WindowsFirewallLocalDetail,
};

impl Display for WindowsFirewallComHresult {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{:08X}", self.raw_code)
    }
}

impl Display for WindowsFirewallLocalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(operation={}",
            self.failure_kind.name(),
            self.operation.name()
        )?;
        if let Some(com_operation) = self.com_operation {
            write!(f, ", com_operation={}", com_operation.name())?;
        }
        if let Some(hresult) = self.hresult {
            write!(f, ", hresult={hresult}")?;
        }
        if let Some(rule_label) = &self.rule_label {
            write!(f, ", rule_label={rule_label}")?;
        }
        f.write_str(")")
    }
}

impl Display for WindowsFirewallErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalFailure(detail) => Display::fmt(detail, f),
            Self::FirewallDeclaration(decl_err) => Display::fmt(decl_err, f),
            Self::IdempotencyStore(store_err) => Display::fmt(store_err, f),
        }
    }
}

impl Debug for WindowsFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("WindowsFirewallError");
        builder
            .field("target_platform", &self.target_platform().name())
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name())
            .field("cause", self.cause())
            .field("recovery_action", &self.recovery_action().name());
        match self.unconsumed_presence_nonce() {
            Some(nonce) => builder.field("unconsumed_presence_nonce", nonce),
            None => builder.field("unconsumed_presence_nonce", &"none"),
        };
        builder.finish()
    }
}

impl Display for WindowsFirewallError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter-firewall-windows error [platform={}, disposition={}, cause_kind={}, recovery_action={}, unconsumed_presence_nonce=",
            self.target_platform().name(),
            self.disposition().name(),
            self.cause_kind().name(),
            self.recovery_action().name(),
        )?;
        match self.unconsumed_presence_nonce() {
            Some(nonce) => write!(f, "{nonce}")?,
            None => f.write_str("none")?,
        }
        write!(f, "]: {}", self.cause())
    }
}

impl Display for WindowsFirewallErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized windows firewall error identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode {
                domain,
                unrecognized_code,
            } => write!(
                f,
                "unrecognized windows firewall error wire code {unrecognized_code} in domain {}",
                domain.name()
            ),
            Self::NonFailureHresult { raw_code } => write!(
                f,
                "non-failure Win32/COM HRESULT 0x{raw_code:08X} ({raw_code}) refused; expected raw_code < 0"
            ),
            Self::ComApiFaultRequiresOperationAndHresult => f.write_str(
                "com_api_fault local detail requires both com_operation and sanitized negative hresult",
            ),
            Self::UnconsumedPresenceOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use presence nonce refused on post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedPresenceOnReplayedStoreFailure => f.write_str(
                "unconsumed single-use presence nonce refused on replayed idempotency store failure",
            ),
        }
    }
}

impl Error for WindowsFirewallErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
