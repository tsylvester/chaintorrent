//! Secret-free `Debug`, `Display`, `std::error::Error`, and test-configuration `PartialEq`/`Eq` implementations for [`super`].

use std::error::Error;
use std::fmt;

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;

use super::interface::{
    WindowsDpapiBackendDetail, WindowsDpapiCauseInput, WindowsDpapiError, WindowsDpapiErrorSplit,
    WindowsDpapiErrorState, WindowsDpapiErrorValidationError,
};

impl fmt::Display for WindowsDpapiBackendDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.failure_kind.name())?;
        if let Some(slot_id) = self.slot_id {
            write!(f, " slot_id={slot_id:?}")?;
        }
        if let Some(expected_width) = self.expected_width {
            write!(f, " expected_width={}", expected_width.name())?;
        }
        if let Some(fencing_token) = self.fencing_token {
            write!(f, " fencing_token={fencing_token}")?;
        }
        if let Some(win32_error_code) = self.win32_error_code {
            write!(f, " win32_error_code=0x{win32_error_code:08X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for WindowsDpapiCauseInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DpapiBackend(detail) => f.debug_tuple("DpapiBackend").field(detail).finish(),
            Self::IdempotencyStore(source) => {
                f.debug_tuple("IdempotencyStore").field(source).finish()
            }
        }
    }
}

impl fmt::Debug for WindowsDpapiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("WindowsDpapiError");
        builder
            .field("member_identifier", &WINDOWS_DPAPI_IDENTIFIER.name())
            .field("disposition", &self.disposition().name())
            .field("operation_kind", &self.operation_kind().name())
            .field("cause_kind", &self.cause_kind().name());
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                detail,
                unconsumed_inputs,
                ..
            } => builder
                .field("detail", detail)
                .field("unconsumed_inputs", unconsumed_inputs)
                .finish(),
            WindowsDpapiErrorState::PostCustodyBackend { detail, .. } => {
                builder.field("detail", detail).finish()
            }
            WindowsDpapiErrorState::PreEffectIdempotencyStore {
                source,
                unconsumed_inputs,
                ..
            } => builder
                .field("source", source)
                .field("unconsumed_inputs", unconsumed_inputs)
                .finish(),
            WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => {
                builder.field("source", source).finish()
            }
        }
    }
}

impl fmt::Display for WindowsDpapiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member_name = WINDOWS_DPAPI_IDENTIFIER.name();
        let disposition_name = self.disposition().name();
        let operation_name = self.operation_kind().name();
        let cause_name = self.cause_kind().name();
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                detail,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "{member_name} {operation_name} {disposition_name} [{cause_name}]: {detail} (unconsumed_inputs={unconsumed_inputs})"
            ),
            WindowsDpapiErrorState::PostCustodyBackend { detail, .. } => write!(
                f,
                "{member_name} {operation_name} {disposition_name} [{cause_name}]: {detail}"
            ),
            WindowsDpapiErrorState::PreEffectIdempotencyStore {
                source,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "{member_name} {operation_name} {disposition_name} [{cause_name}]: {source} (unconsumed_inputs={unconsumed_inputs})"
            ),
            WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => write!(
                f,
                "{member_name} {operation_name} {disposition_name} [{cause_name}]: {source}"
            ),
        }
    }
}

impl Error for WindowsDpapiError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectIdempotencyStore { source, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => Some(source),
            WindowsDpapiErrorState::PreEffectBackend { .. }
            | WindowsDpapiErrorState::PostCustodyBackend { .. } => None,
        }
    }
}

impl fmt::Debug for WindowsDpapiErrorSplit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiErrorSplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl fmt::Display for WindowsDpapiErrorValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnconsumedInputsOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed credential-store inputs are forbidden on post-custody disposition {}",
                disposition.name()
            ),
            Self::IdempotencyDispositionMismatch { declared, inner } => write!(
                f,
                "declared credential-store disposition {} disagrees with inner idempotency-store disposition {}",
                declared.name(),
                inner.name()
            ),
        }
    }
}

impl Error for WindowsDpapiErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnconsumedInputsOnPostCustodyDisposition { .. }
            | Self::IdempotencyDispositionMismatch { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for WindowsDpapiError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition() != other.disposition()
            || self.operation_kind() != other.operation_kind()
        {
            return false;
        }
        match (&*self.state, &*other.state) {
            (
                WindowsDpapiErrorState::PreEffectBackend {
                    detail: lhs_detail,
                    unconsumed_inputs: lhs_inputs,
                    ..
                },
                WindowsDpapiErrorState::PreEffectBackend {
                    detail: rhs_detail,
                    unconsumed_inputs: rhs_inputs,
                    ..
                },
            ) => lhs_detail == rhs_detail && lhs_inputs == rhs_inputs,
            (
                WindowsDpapiErrorState::PostCustodyBackend {
                    detail: lhs_detail, ..
                },
                WindowsDpapiErrorState::PostCustodyBackend {
                    detail: rhs_detail, ..
                },
            ) => lhs_detail == rhs_detail,
            (
                WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    source: lhs_source,
                    unconsumed_inputs: lhs_inputs,
                    ..
                },
                WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    source: rhs_source,
                    unconsumed_inputs: rhs_inputs,
                    ..
                },
            ) => lhs_source == rhs_source && lhs_inputs == rhs_inputs,
            (
                WindowsDpapiErrorState::PostCustodyIdempotencyStore {
                    source: lhs_source, ..
                },
                WindowsDpapiErrorState::PostCustodyIdempotencyStore {
                    source: rhs_source, ..
                },
            ) => lhs_source == rhs_source,
            (
                WindowsDpapiErrorState::PreEffectBackend { .. }
                | WindowsDpapiErrorState::PostCustodyBackend { .. }
                | WindowsDpapiErrorState::PreEffectIdempotencyStore { .. }
                | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. },
                WindowsDpapiErrorState::PreEffectBackend { .. }
                | WindowsDpapiErrorState::PostCustodyBackend { .. }
                | WindowsDpapiErrorState::PreEffectIdempotencyStore { .. }
                | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. },
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for WindowsDpapiError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for WindowsDpapiErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for WindowsDpapiErrorSplit {}
