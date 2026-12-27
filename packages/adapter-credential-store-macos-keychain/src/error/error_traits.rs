//! Secret-free [`std::fmt::Debug`], [`std::fmt::Display`], [`std::error::Error`], and `test-support` equality implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use credential_store_port::error::CredentialStoreUnconsumedInputs;

use super::interface::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainErrorSplit, MacosKeychainErrorState,
    MacosKeychainErrorValidationError, PostCustodyMacosKeychainCause,
};

struct OptionalStatusDisplay(Option<i32>);

impl Display for OptionalStatusDisplay {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(code) => write!(f, "{code}"),
            None => f.write_str("none"),
        }
    }
}

impl Debug for MacosKeychainCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            } => f
                .debug_struct("OsKeychain")
                .field("kind", &kind.name())
                .field("os_status_code", os_status_code)
                .field("has_target_slot_id", &target_slot_id.is_some())
                .finish(),
            Self::HolderScopeRefused => f.write_str("HolderScopeRefused"),
            Self::SlotPrecondition {
                kind,
                target_slot_id,
            } => f
                .debug_struct("SlotPrecondition")
                .field("kind", &kind.name())
                .field("target_slot_id", target_slot_id)
                .finish(),
            Self::IdempotencyStore(inner) => {
                f.debug_tuple("IdempotencyStore").field(inner).finish()
            }
            Self::IdempotencyPrimitive(inner) => {
                f.debug_tuple("IdempotencyPrimitive").field(inner).finish()
            }
            Self::SecretBoundary(inner) => f.debug_tuple("SecretBoundary").field(inner).finish(),
            Self::SingleUseBoundary(inner) => {
                f.debug_tuple("SingleUseBoundary").field(inner).finish()
            }
        }
    }
}

impl Display for MacosKeychainCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            } => write!(
                f,
                "{}: failure={}, os_status={}, has_target_slot={}",
                self.cause_kind().name(),
                kind.name(),
                OptionalStatusDisplay(*os_status_code),
                target_slot_id.is_some()
            ),
            Self::HolderScopeRefused => f.write_str(self.cause_kind().name()),
            Self::SlotPrecondition { kind, .. } => {
                write!(
                    f,
                    "{}: precondition={}",
                    self.cause_kind().name(),
                    kind.name()
                )
            }
            Self::IdempotencyStore(inner) => {
                write!(f, "{}: {inner}", self.cause_kind().name())
            }
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "{}: {inner}", self.cause_kind().name())
            }
            Self::SecretBoundary(inner) => {
                write!(f, "{}: {inner}", self.cause_kind().name())
            }
            Self::SingleUseBoundary(inner) => {
                write!(f, "{}: {inner}", self.cause_kind().name())
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MacosKeychainCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::OsKeychain {
                    kind: lhs_kind,
                    os_status_code: lhs_code,
                    target_slot_id: lhs_slot,
                },
                Self::OsKeychain {
                    kind: rhs_kind,
                    os_status_code: rhs_code,
                    target_slot_id: rhs_slot,
                },
            ) => lhs_kind == rhs_kind && lhs_code == rhs_code && lhs_slot == rhs_slot,
            (Self::HolderScopeRefused, Self::HolderScopeRefused) => true,
            (
                Self::SlotPrecondition {
                    kind: lhs_kind,
                    target_slot_id: lhs_slot,
                },
                Self::SlotPrecondition {
                    kind: rhs_kind,
                    target_slot_id: rhs_slot,
                },
            ) => lhs_kind == rhs_kind && lhs_slot == rhs_slot,
            (Self::IdempotencyStore(lhs), Self::IdempotencyStore(rhs)) => lhs == rhs,
            (Self::IdempotencyPrimitive(lhs), Self::IdempotencyPrimitive(rhs)) => lhs == rhs,
            (Self::SecretBoundary(lhs), Self::SecretBoundary(rhs)) => lhs == rhs,
            (Self::SingleUseBoundary(lhs), Self::SingleUseBoundary(rhs)) => lhs == rhs,
            (
                Self::OsKeychain { .. }
                | Self::HolderScopeRefused
                | Self::SlotPrecondition { .. }
                | Self::IdempotencyStore(_)
                | Self::IdempotencyPrimitive(_)
                | Self::SecretBoundary(_)
                | Self::SingleUseBoundary(_),
                Self::OsKeychain { .. }
                | Self::HolderScopeRefused
                | Self::SlotPrecondition { .. }
                | Self::IdempotencyStore(_)
                | Self::IdempotencyPrimitive(_)
                | Self::SecretBoundary(_)
                | Self::SingleUseBoundary(_),
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MacosKeychainCause {}

impl Debug for PostCustodyMacosKeychainCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            } => f
                .debug_struct("OsKeychain")
                .field("kind", &kind.name())
                .field("os_status_code", os_status_code)
                .field("has_target_slot_id", &target_slot_id.is_some())
                .finish(),
            Self::IdempotencyStore(inner) => {
                f.debug_tuple("IdempotencyStore").field(inner).finish()
            }
        }
    }
}

impl Display for PostCustodyMacosKeychainCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            } => write!(
                f,
                "os_keychain: failure={}, os_status={}, has_target_slot={}",
                kind.name(),
                OptionalStatusDisplay(*os_status_code),
                target_slot_id.is_some()
            ),
            Self::IdempotencyStore(inner) => write!(f, "idempotency_store: {inner}"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PostCustodyMacosKeychainCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::OsKeychain {
                    kind: lhs_kind,
                    os_status_code: lhs_code,
                    target_slot_id: lhs_slot,
                },
                Self::OsKeychain {
                    kind: rhs_kind,
                    os_status_code: rhs_code,
                    target_slot_id: rhs_slot,
                },
            ) => lhs_kind == rhs_kind && lhs_code == rhs_code && lhs_slot == rhs_slot,
            (Self::IdempotencyStore(lhs), Self::IdempotencyStore(rhs)) => lhs == rhs,
            (Self::OsKeychain { .. }, Self::IdempotencyStore(_))
            | (Self::IdempotencyStore(_), Self::OsKeychain { .. }) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PostCustodyMacosKeychainCause {}

impl Debug for MacosKeychainError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let empty = CredentialStoreUnconsumedInputs::empty();
        let unconsumed_inputs = match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            MacosKeychainErrorState::PostCustody { .. } => &empty,
        };
        f.debug_struct("MacosKeychainError")
            .field("adapter", &"adapter_credential_store_macos_keychain")
            .field("operation_kind", &self.operation_kind().name())
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("cause", self.cause())
            .field("unconsumed_inputs", unconsumed_inputs)
            .finish()
    }
}

impl Display for MacosKeychainError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let operation_name = self.operation_kind().name();
        let disposition_name = self.disposition().name();
        let recovery_name = self.recovery_action().name();
        let empty = CredentialStoreUnconsumedInputs::empty();
        let unconsumed_inputs = match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            MacosKeychainErrorState::PostCustody { .. } => &empty,
        };
        write!(
            f,
            "adapter_credential_store_macos_keychain {operation_name} failed ({disposition_name}, recovery={recovery_name}, unconsumed=[{unconsumed_inputs}]): {}",
            self.cause()
        )
    }
}

impl Error for MacosKeychainError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.cause() {
            MacosKeychainCause::IdempotencyStore(inner) => Some(&**inner),
            MacosKeychainCause::IdempotencyPrimitive(inner) => Some(inner),
            MacosKeychainCause::SecretBoundary(inner) => Some(inner),
            MacosKeychainCause::SingleUseBoundary(inner) => Some(inner),
            MacosKeychainCause::OsKeychain { .. }
            | MacosKeychainCause::HolderScopeRefused
            | MacosKeychainCause::SlotPrecondition { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MacosKeychainError {
    fn eq(&self, other: &Self) -> bool {
        let empty = CredentialStoreUnconsumedInputs::empty();
        let lhs_unconsumed = match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            MacosKeychainErrorState::PostCustody { .. } => &empty,
        };
        let rhs_unconsumed = match &*other.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            MacosKeychainErrorState::PostCustody { .. } => &empty,
        };
        self.disposition() == other.disposition()
            && self.operation_kind() == other.operation_kind()
            && self.cause() == other.cause()
            && lhs_unconsumed == rhs_unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MacosKeychainError {}

impl Debug for MacosKeychainErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacosKeychainErrorSplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MacosKeychainErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MacosKeychainErrorSplit {}

impl Display for MacosKeychainErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconsumedInputsOnPostCustody { disposition } => write!(
                f,
                "unconsumed secret or single-use wrappers are forbidden on post-custody disposition {}",
                disposition.name()
            ),
            Self::PostCustodyDispositionOnLocalPrecondition {
                disposition,
                cause_kind,
            } => write!(
                f,
                "post-custody disposition {} is forbidden on local pre-effect cause {}",
                disposition.name(),
                cause_kind.name()
            ),
        }
    }
}

impl Error for MacosKeychainErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
