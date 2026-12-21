//! Secret-free [`std::fmt::Debug`], [`std::fmt::Display`], [`std::error::Error`], and `test-support` equality implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use super::interface::SyntheticCredentialStoreMemberError;
use super::interface::{
    CredentialStoreCauseInput, CredentialStoreError, CredentialStoreErrorState,
    CredentialStoreErrorValidationError, CredentialStoreReceiptFormMismatch,
    CredentialStoreRefusalDetail, CredentialStoreUnconsumedInputs,
    PreEffectCredentialStoreRefusalDetail,
};

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

impl Display for CredentialStoreReceiptFormMismatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let slot_name = self.expected_slot().slot_name();
        match self {
            Self::HolderPrincipalInput { received_form } => {
                write!(f, "slot={slot_name} received_form={}", received_form.name())
            }
            Self::SingleUseWrappingKeyInput {
                expected_form,
                received_form,
            } => write!(
                f,
                "slot={slot_name} expected_form={} received_form={}",
                OptionalDisplay(*expected_form),
                OptionalDisplay(*received_form)
            ),
            Self::SlotReceiptOutput {
                expected_custody_mode,
                received_custody_mode,
            } => write!(
                f,
                "slot={slot_name} expected_custody_mode={} received_custody_mode={}",
                expected_custody_mode.name(),
                received_custody_mode.name()
            ),
            Self::LoadedWrappingKeyOutput {
                expected_form,
                received_form,
            } => write!(
                f,
                "slot={slot_name} expected_form={} received_form={}",
                OptionalDisplay(*expected_form),
                OptionalDisplay(*received_form)
            ),
        }
    }
}

impl Display for PreEffectCredentialStoreRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.into_refusal_detail(), f)
    }
}

impl Display for CredentialStoreRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { mismatch } => {
                write!(f, "{}: {mismatch}", self.kind_name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{}: identifier={}", self.kind_name(), identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}: record_version={} fencing_token={} fact_kind={} settled_at_unix_millis={}",
                self.kind_name(),
                outcome.record_version().name(),
                outcome.fencing_token(),
                outcome.observation().fact_kind().name(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind_name()),
        }
    }
}

impl Debug for CredentialStoreUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreUnconsumedInputs")
            .field("single_use_wrapping_key", &self.single_use_wrapping_key)
            .field("secret_material", &self.secret_material)
            .finish()
    }
}

impl Display for CredentialStoreUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single_use_wrapping_key={}, secret_material={}",
            OptionalDisplay(self.single_use_wrapping_key.as_ref()),
            OptionalDisplay(self.secret_material.as_ref())
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        self.single_use_wrapping_key == other.single_use_wrapping_key
            && self.secret_material == other.secret_material
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreUnconsumedInputs {}

impl Debug for CredentialStoreCauseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => f
                .debug_struct("MemberSource")
                .field("member_identifier", &member_identifier.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Debug for CredentialStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let empty = CredentialStoreUnconsumedInputs::empty();
        let unconsumed_inputs = match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => &empty,
        };
        f.debug_struct("CredentialStoreError")
            .field("family", &"credential_store_port")
            .field("operation_kind", &self.operation_kind().name())
            .field("disposition", &self.disposition().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("cause", &self.cause())
            .field("unconsumed_inputs", unconsumed_inputs)
            .finish()
    }
}

impl Display for CredentialStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let operation_name = self.operation_kind().name();
        let disposition_name = self.disposition().name();
        let recovery_name = self.recovery_action().name();
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                member_identifier,
                source,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "credential_store_port {operation_name} failed ({disposition_name}, member={}, recovery={recovery_name}, unconsumed=[{unconsumed_inputs}]): {source}",
                member_identifier.name()
            ),
            CredentialStoreErrorState::PostCustodyMemberSource {
                member_identifier,
                source,
                ..
            } => write!(
                f,
                "credential_store_port {operation_name} failed ({disposition_name}, member={}, recovery={recovery_name}, unconsumed=[{}]): {source}",
                member_identifier.name(),
                CredentialStoreUnconsumedInputs::empty()
            ),
            CredentialStoreErrorState::PreEffectRefusal {
                detail,
                unconsumed_inputs,
                ..
            } => write!(
                f,
                "credential_store_port {operation_name} refused ({disposition_name}, recovery={recovery_name}, unconsumed=[{unconsumed_inputs}]): {detail}"
            ),
            CredentialStoreErrorState::ReplayedFailure { detail, .. } => write!(
                f,
                "credential_store_port {operation_name} replayed ({disposition_name}, recovery={recovery_name}, unconsumed=[{}]): {detail}",
                CredentialStoreUnconsumedInputs::empty()
            ),
        }
    }
}

impl Error for CredentialStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { source, .. }
            | CredentialStoreErrorState::PostCustodyMemberSource { source, .. } => Some(&**source),
            CredentialStoreErrorState::PreEffectRefusal { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreError {
    fn eq(&self, other: &Self) -> bool {
        let metadata_eq = self.disposition() == other.disposition()
            && self.operation_kind() == other.operation_kind();
        let cause_eq = match (&*self.state, &*other.state) {
            (
                CredentialStoreErrorState::PreEffectMemberSource {
                    member_identifier: lhs_id,
                    ..
                }
                | CredentialStoreErrorState::PostCustodyMemberSource {
                    member_identifier: lhs_id,
                    ..
                },
                CredentialStoreErrorState::PreEffectMemberSource {
                    member_identifier: rhs_id,
                    ..
                }
                | CredentialStoreErrorState::PostCustodyMemberSource {
                    member_identifier: rhs_id,
                    ..
                },
            ) => lhs_id == rhs_id,
            (
                CredentialStoreErrorState::PreEffectRefusal {
                    detail: lhs_detail, ..
                }
                | CredentialStoreErrorState::ReplayedFailure {
                    detail: lhs_detail, ..
                },
                CredentialStoreErrorState::PreEffectRefusal {
                    detail: rhs_detail, ..
                }
                | CredentialStoreErrorState::ReplayedFailure {
                    detail: rhs_detail, ..
                },
            ) => lhs_detail == rhs_detail,
            (
                CredentialStoreErrorState::PreEffectMemberSource { .. }
                | CredentialStoreErrorState::PostCustodyMemberSource { .. },
                CredentialStoreErrorState::PreEffectRefusal { .. }
                | CredentialStoreErrorState::ReplayedFailure { .. },
            )
            | (
                CredentialStoreErrorState::PreEffectRefusal { .. }
                | CredentialStoreErrorState::ReplayedFailure { .. },
                CredentialStoreErrorState::PreEffectMemberSource { .. }
                | CredentialStoreErrorState::PostCustodyMemberSource { .. },
            ) => false,
        };
        let empty = CredentialStoreUnconsumedInputs::empty();
        let lhs_unconsumed = match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => &empty,
        };
        let rhs_unconsumed = match &*other.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => &empty,
        };
        metadata_eq && cause_eq && lhs_unconsumed == rhs_unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreError {}

impl Display for CredentialStoreErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconsumedInputsOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed secret or single-use wrappers are forbidden on post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputsOnReplayedFailure => f.write_str(
                "unconsumed secret or single-use wrappers are forbidden on replayed_failure",
            ),
            Self::AmbiguousDispositionOnReplayedFailure => f.write_str(
                "ambiguous_in_flight_failure disposition is forbidden on settled replayed_failure",
            ),
            Self::PostCustodyDispositionOnPreEffectRefusal { disposition } => write!(
                f,
                "post-custody disposition {} is forbidden on a pre-effect family refusal detail",
                disposition.name()
            ),
        }
    }
}

impl Error for CredentialStoreErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for SyntheticCredentialStoreMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for SyntheticCredentialStoreMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
