//! Secret-free [`std::fmt::Debug`], [`std::fmt::Display`], [`std::error::Error`], and cross-configuration [`PartialEq`]/[`Eq`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use credential_store_port::error::CredentialStoreUnconsumedInputs;

use crate::declaration::MEMBER_IDENTIFIER;

use super::interface::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceCauseInput, LinuxSecretServiceError,
    LinuxSecretServiceErrorSplit, LinuxSecretServiceErrorState,
    LinuxSecretServiceErrorValidationError, LinuxSecretServicePreEffectCause,
};

struct OptionalName(Option<&'static str>);

impl Display for OptionalName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(name) => f.write_str(name),
            None => f.write_str("none"),
        }
    }
}

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

impl Display for LinuxSecretServicePreEffectCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HolderPrincipalUnauthorized => f.write_str(self.error_kind().name()),
            Self::WrappingKeyWidthRejected { width_class } => write!(
                f,
                "{}: width_class={}",
                self.error_kind().name(),
                OptionalName(width_class.map(|width| width.name()))
            ),
            Self::SlotLifecycleViolation {
                slot_id: _,
                expected_state,
                observed_state,
                fencing_token,
            } => write!(
                f,
                "{}: expected_state={} observed_state={} fencing_token={}",
                self.error_kind().name(),
                OptionalName(expected_state.map(|state| state.name())),
                OptionalName(observed_state.map(|state| state.name())),
                OptionalDisplay(*fencing_token)
            ),
        }
    }
}

impl Display for LinuxSecretServiceBackendFailureDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "failure_kind={} slot_present={} fencing_token={}",
            self.failure_kind.name(),
            self.slot_id.is_some(),
            OptionalDisplay(self.fencing_token)
        )
    }
}

impl Debug for LinuxSecretServiceCauseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreEffect(cause) => f.debug_tuple("PreEffect").field(cause).finish(),
            Self::Backend(detail) => f.debug_tuple("Backend").field(detail).finish(),
            Self::InnerIdempotencyStore(source) => f
                .debug_tuple("InnerIdempotencyStore")
                .field(source)
                .finish(),
        }
    }
}

impl Debug for LinuxSecretServiceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                disposition,
                operation_kind,
                cause,
                unconsumed_inputs,
            } => f
                .debug_struct("LinuxSecretServiceError")
                .field("disposition", disposition)
                .field("operation_kind", operation_kind)
                .field("cause", cause)
                .field("unconsumed_inputs", unconsumed_inputs)
                .finish(),
            LinuxSecretServiceErrorState::PreEffectBackendFailure {
                disposition,
                operation_kind,
                detail,
                unconsumed_inputs,
            } => f
                .debug_struct("LinuxSecretServiceError")
                .field("disposition", disposition)
                .field("operation_kind", operation_kind)
                .field("detail", detail)
                .field("unconsumed_inputs", unconsumed_inputs)
                .finish(),
            LinuxSecretServiceErrorState::PostCustodyBackendFailure {
                disposition,
                operation_kind,
                detail,
            } => f
                .debug_struct("LinuxSecretServiceError")
                .field("disposition", disposition)
                .field("operation_kind", operation_kind)
                .field("detail", detail)
                .finish(),
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                disposition,
                operation_kind,
                source,
                unconsumed_inputs,
            } => f
                .debug_struct("LinuxSecretServiceError")
                .field("disposition", disposition)
                .field("operation_kind", operation_kind)
                .field("source", source)
                .field("unconsumed_inputs", unconsumed_inputs)
                .finish(),
            LinuxSecretServiceErrorState::PostCustodyInnerIdempotency {
                disposition,
                operation_kind,
                source,
            } => f
                .debug_struct("LinuxSecretServiceError")
                .field("disposition", disposition)
                .field("operation_kind", operation_kind)
                .field("source", source)
                .finish(),
        }
    }
}

impl Display for LinuxSecretServiceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member = MEMBER_IDENTIFIER.name();
        let operation = self.operation_kind().name();
        let disposition = self.disposition().name();
        let kind = self.error_kind().name();
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                cause,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "{member}: operation={operation} disposition={disposition} kind={kind} cause=({cause}) unconsumed_inputs=({unconsumed_inputs})"
            ),
            LinuxSecretServiceErrorState::PreEffectBackendFailure {
                detail,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "{member}: operation={operation} disposition={disposition} kind={kind} detail=({detail}) unconsumed_inputs=({unconsumed_inputs})"
            ),
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { detail, .. } => write!(
                f,
                "{member}: operation={operation} disposition={disposition} kind={kind} detail=({detail})"
            ),
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                source,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "{member}: operation={operation} disposition={disposition} kind={kind} source=({source}) unconsumed_inputs=({unconsumed_inputs})"
            ),
            LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { source, .. } => write!(
                f,
                "{member}: operation={operation} disposition={disposition} kind={kind} source=({source})"
            ),
        }
    }
}

impl Error for LinuxSecretServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency { source, .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { source, .. } => {
                Some(source)
            }
            LinuxSecretServiceErrorState::PreEffectCause { .. }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn unconsumed_inputs_eq(
    lhs: Option<&CredentialStoreUnconsumedInputs>,
    rhs: Option<&CredentialStoreUnconsumedInputs>,
) -> bool {
    let empty = CredentialStoreUnconsumedInputs::empty();
    let lhs_ref = lhs.unwrap_or(&empty);
    let rhs_ref = rhs.unwrap_or(&empty);
    lhs_ref == rhs_ref
}

#[cfg(any(test, feature = "test-support"))]
fn borrow_unconsumed_inputs(
    state: &LinuxSecretServiceErrorState,
) -> Option<&CredentialStoreUnconsumedInputs> {
    match state {
        LinuxSecretServiceErrorState::PreEffectCause {
            unconsumed_inputs, ..
        }
        | LinuxSecretServiceErrorState::PreEffectBackendFailure {
            unconsumed_inputs, ..
        }
        | LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
            unconsumed_inputs, ..
        } => Some(unconsumed_inputs),
        LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. }
        | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => None,
    }
}

impl PartialEq for LinuxSecretServiceError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition() != other.disposition()
            || self.operation_kind() != other.operation_kind()
            || self.cause() != other.cause()
        {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            unconsumed_inputs_eq(
                borrow_unconsumed_inputs(&self.state),
                borrow_unconsumed_inputs(&other.state),
            )
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_single_use_form() == other.unconsumed_single_use_form()
                && self.unconsumed_secret_form() == other.unconsumed_secret_form()
        }
    }
}

impl Eq for LinuxSecretServiceError {}

impl Debug for LinuxSecretServiceErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSecretServiceErrorSplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl PartialEq for LinuxSecretServiceErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        if self.error_without_inputs != other.error_without_inputs {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_inputs == other.unconsumed_inputs
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_inputs.single_use_form_descriptor()
                == other.unconsumed_inputs.single_use_form_descriptor()
                && self.unconsumed_inputs.secret_form_descriptor()
                    == other.unconsumed_inputs.secret_form_descriptor()
        }
    }
}

impl Eq for LinuxSecretServiceErrorSplit {}

impl Display for LinuxSecretServiceErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconsumedInputsOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed inputs forbidden on post-custody disposition={}",
                disposition.name()
            ),
            Self::PostCustodyDispositionOnPreEffectCause {
                disposition,
                error_kind,
            } => write!(
                f,
                "post-custody disposition={} forbidden on pre-effect cause={}",
                disposition.name(),
                error_kind.name()
            ),
        }
    }
}

impl Error for LinuxSecretServiceErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
