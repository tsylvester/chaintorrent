//! Form-descriptor-only `Debug` and `Display`, `std::error::Error::source`, and outer `PartialEq`/`Eq` (with `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper equality) for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use crate::declaration::SidecarUnconsumedSingleUseItem;

use super::interface::{
    PostCustodyMemberSourceErrorParams, PreEffectMemberSourceErrorParams,
    PreEffectRefusalErrorParams, SidecarRecoveredSingleUseInputs, SidecarStageCause,
    SidecarStageError, SidecarStageErrorConstructorParams, SidecarStageErrorParts,
    SidecarStageErrorTryNewError, SidecarUnconsumedItemDescriptor,
};

pub(super) fn project_unconsumed_descriptors(
    items: &[SidecarUnconsumedSingleUseItem],
) -> Vec<SidecarUnconsumedItemDescriptor> {
    items
        .iter()
        .map(SidecarUnconsumedItemDescriptor::from_item)
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
fn unconsumed_items_eq(
    left: &[SidecarUnconsumedSingleUseItem],
    right: &[SidecarUnconsumedSingleUseItem],
) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut equal = Choice::from(1_u8);
    for (left_item, right_item) in left.iter().zip(right.iter()) {
        equal &= left_item.ct_eq(right_item);
    }
    bool::from(equal)
}

#[cfg(not(any(test, feature = "test-support")))]
fn unconsumed_items_eq(
    left: &[SidecarUnconsumedSingleUseItem],
    right: &[SidecarUnconsumedSingleUseItem],
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left_item, right_item)| {
                SidecarUnconsumedItemDescriptor::from_item(left_item)
                    == SidecarUnconsumedItemDescriptor::from_item(right_item)
            })
}

#[cfg(any(test, feature = "test-support"))]
fn ct_slice_eq<T: ConstantTimeEq>(left: &[T], right: &[T]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0_u8);
    }
    let mut equal = Choice::from(1_u8);
    for (left_item, right_item) in left.iter().zip(right.iter()) {
        equal &= left_item.ct_eq(right_item);
    }
    equal
}

impl Debug for SidecarStageErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageErrorConstructorParams")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("member_identifier", &self.member_identifier)
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_descriptors",
                &project_unconsumed_descriptors(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl PartialEq for SidecarStageErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
            && self.cause == other.cause
            && unconsumed_items_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for SidecarStageErrorConstructorParams {}

impl Debug for SidecarStageErrorTryNewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedForPostCustodyDisposition {
                disposition,
                unconsumed_single_use_inputs,
            } => f
                .debug_struct("SidecarStageErrorTryNewError::DisallowedForPostCustodyDisposition")
                .field("disposition", disposition)
                .field(
                    "unconsumed_single_use_descriptors",
                    &project_unconsumed_descriptors(unconsumed_single_use_inputs),
                )
                .finish(),
            Self::ForbiddenOnReplayOrClaimedOutput {
                refusal_kind,
                unconsumed_single_use_inputs,
            } => f
                .debug_struct("SidecarStageErrorTryNewError::ForbiddenOnReplayOrClaimedOutput")
                .field("refusal_kind", refusal_kind)
                .field(
                    "unconsumed_single_use_descriptors",
                    &project_unconsumed_descriptors(unconsumed_single_use_inputs),
                )
                .finish(),
        }
    }
}

impl Display for SidecarStageErrorTryNewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedForPostCustodyDisposition {
                disposition,
                unconsumed_single_use_inputs,
            } => write!(
                f,
                "unconsumed single-use inputs (count={}) are disallowed under post-custody disposition {}",
                unconsumed_single_use_inputs.len(),
                disposition.name()
            ),
            Self::ForbiddenOnReplayOrClaimedOutput {
                refusal_kind,
                unconsumed_single_use_inputs,
            } => write!(
                f,
                "unconsumed single-use inputs (count={}) are forbidden on non-recoverable refusal {}",
                unconsumed_single_use_inputs.len(),
                refusal_kind.name()
            ),
        }
    }
}

impl Error for SidecarStageErrorTryNewError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl PartialEq for SidecarStageErrorTryNewError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::DisallowedForPostCustodyDisposition {
                    disposition: left_disp,
                    unconsumed_single_use_inputs: left_items,
                },
                Self::DisallowedForPostCustodyDisposition {
                    disposition: right_disp,
                    unconsumed_single_use_inputs: right_items,
                },
            ) => left_disp == right_disp && unconsumed_items_eq(left_items, right_items),
            (
                Self::ForbiddenOnReplayOrClaimedOutput {
                    refusal_kind: left_kind,
                    unconsumed_single_use_inputs: left_items,
                },
                Self::ForbiddenOnReplayOrClaimedOutput {
                    refusal_kind: right_kind,
                    unconsumed_single_use_inputs: right_items,
                },
            ) => left_kind == right_kind && unconsumed_items_eq(left_items, right_items),
            (
                Self::DisallowedForPostCustodyDisposition { .. },
                Self::ForbiddenOnReplayOrClaimedOutput { .. },
            )
            | (
                Self::ForbiddenOnReplayOrClaimedOutput { .. },
                Self::DisallowedForPostCustodyDisposition { .. },
            ) => false,
        }
    }
}

impl Eq for SidecarStageErrorTryNewError {}

impl Debug for PreEffectMemberSourceErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreEffectMemberSourceErrorParams")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("member_identifier", &self.member_identifier)
            .field("source", &self.source)
            .field(
                "unconsumed_single_use_descriptors",
                &project_unconsumed_descriptors(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl PartialEq for PreEffectMemberSourceErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
            && unconsumed_items_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PreEffectMemberSourceErrorParams {}

impl PartialEq for PostCustodyMemberSourceErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
    }
}

impl Eq for PostCustodyMemberSourceErrorParams {}

impl Debug for PreEffectRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreEffectRefusalErrorParams")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("member_identifier", &self.member_identifier)
            .field("detail", &self.detail)
            .field(
                "unconsumed_single_use_descriptors",
                &project_unconsumed_descriptors(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl PartialEq for PreEffectRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
            && self.detail == other.detail
            && unconsumed_items_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PreEffectRefusalErrorParams {}

impl Debug for SidecarRecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarRecoveredSingleUseInputs")
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("deployment_identities", &self.deployment_identities)
            .field("capsule_coins", &self.capsule_coins)
            .finish()
    }
}

impl Display for SidecarRecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarRecoveredSingleUseInputs(piece_group_keys={}, encapsulated_keys={}, deployment_identities={}, capsule_coins={})",
            self.piece_group_keys.len(),
            self.encapsulated_keys.len(),
            self.deployment_identities.len(),
            self.capsule_coins.len()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarRecoveredSingleUseInputs {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_slice_eq(&self.piece_group_keys, &other.piece_group_keys)
            & ct_slice_eq(&self.encapsulated_keys, &other.encapsulated_keys)
            & ct_slice_eq(&self.deployment_identities, &other.deployment_identities)
            & ct_slice_eq(&self.capsule_coins, &other.capsule_coins)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarRecoveredSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarRecoveredSingleUseInputs {}

impl Debug for SidecarStageErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageErrorParts")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("member_identifier", &self.member_identifier)
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_descriptors",
                &project_unconsumed_descriptors(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl PartialEq for SidecarStageErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
            && self.cause == other.cause
            && unconsumed_items_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for SidecarStageErrorParts {}

impl Debug for SidecarStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageError")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("member_identifier", &self.member_identifier)
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_descriptors",
                &project_unconsumed_descriptors(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for SidecarStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let operation_name = match self.operation {
            Some(operation) => operation.name(),
            None => "none",
        };
        let member_name = match self.member_identifier {
            Some(member) => member.name(),
            None => "none",
        };
        let unconsumed_count = self.unconsumed_single_use_inputs.len();
        match &self.cause {
            SidecarStageCause::MemberSource(source) => write!(
                f,
                "sidecar_stage_error(disposition={}, operation={operation_name}, member={member_name}, cause=member_source({source}), unconsumed_single_use_count={unconsumed_count})",
                self.disposition.name()
            ),
            SidecarStageCause::RefusalDetail(detail) => write!(
                f,
                "sidecar_stage_error(disposition={}, operation={operation_name}, member={member_name}, cause=refusal_detail({detail}), unconsumed_single_use_count={unconsumed_count})",
                self.disposition.name()
            ),
        }
    }
}

impl Error for SidecarStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            SidecarStageCause::MemberSource(source) => Some(&**source),
            SidecarStageCause::RefusalDetail(detail) => detail.callee_source(),
        }
    }
}

impl PartialEq for SidecarStageError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.member_identifier == other.member_identifier
            && self.cause == other.cause
            && unconsumed_items_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for SidecarStageError {}
