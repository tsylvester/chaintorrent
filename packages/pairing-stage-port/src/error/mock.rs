//! Reusable `test-support` [`SyntheticPairingMemberError`] and owned-object `<Type>Overrides` / `build_<type>` builders for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;

use crate::declaration::{PairingInputSlot, PairingRecoverableSingleUseInputs};

use super::interface::{
    OpaquePairingMemberError, PairingErrorDomain, PairingFailedCapability,
    PairingNonRecoverableRefusalDetail, PairingPostCustodyDisposition,
    PairingPostCustodyMemberErrorParams, PairingPreEffectDisposition,
    PairingPreEffectMemberErrorParams, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParams, PairingRecoveryAction, PairingReplayOrClaimRefusalParams,
    PairingStageCause, PairingStageDisposition, PairingStageError, PairingStageErrorParts,
    PairingUnknownIdentifierError, PairingUnknownIdentifierErrorParams,
};

const DEFAULT_SYNTHETIC_MEMBER_SEQUENCE: u32 = 1;
const DEFAULT_UNRECOGNIZED_IDENTIFIER_NAME: &str = "unknown_pairing_error_identifier";

/// Deterministic secret-free synthetic concrete member error enabling opaque member-source downcasting proofs without coupling `pairing-stage-port` to concrete packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SyntheticPairingMemberError {
    /// Deterministic sequence number distinguishing synthetic concrete member failures.
    pub sequence: u32,
}

impl Display for SyntheticPairingMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "synthetic_pairing_member_error(sequence={})",
            self.sequence
        )
    }
}

impl Error for SyntheticPairingMemberError {}

/// Optional field overrides for [`build_synthetic_pairing_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyntheticPairingMemberErrorOverrides {
    /// Optional replacement sequence number.
    pub sequence: Option<u32>,
}

/// Builds a valid [`SyntheticPairingMemberError`] with documented defaults.
#[must_use]
pub fn build_synthetic_pairing_member_error(
    overrides: SyntheticPairingMemberErrorOverrides,
) -> SyntheticPairingMemberError {
    SyntheticPairingMemberError {
        sequence: overrides
            .sequence
            .unwrap_or(DEFAULT_SYNTHETIC_MEMBER_SEQUENCE),
    }
}

/// Optional field overrides for [`build_pairing_unknown_identifier_error_params`] and [`build_pairing_unknown_identifier_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingUnknownIdentifierErrorParamsOverrides {
    /// Optional replacement [`PairingErrorDomain`].
    pub domain: Option<PairingErrorDomain>,
    /// Optional replacement unrecognized boundary spelling.
    pub unrecognized_name: Option<String>,
}

/// Builds valid [`PairingUnknownIdentifierErrorParams`] with documented defaults.
#[must_use]
pub fn build_pairing_unknown_identifier_error_params(
    overrides: PairingUnknownIdentifierErrorParamsOverrides,
) -> PairingUnknownIdentifierErrorParams {
    PairingUnknownIdentifierErrorParams {
        domain: overrides.domain.unwrap_or(PairingErrorDomain::Disposition),
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| DEFAULT_UNRECOGNIZED_IDENTIFIER_NAME.to_owned()),
    }
}

/// Builds a real [`PairingUnknownIdentifierError`] via [`PairingUnknownIdentifierError::new`].
#[must_use]
pub fn build_pairing_unknown_identifier_error(
    overrides: PairingUnknownIdentifierErrorParamsOverrides,
) -> PairingUnknownIdentifierError {
    PairingUnknownIdentifierError::new(build_pairing_unknown_identifier_error_params(overrides))
}

/// Optional field overrides for [`build_pairing_pre_effect_refusal_params`] and [`build_pairing_stage_error`].
#[derive(Debug, Default)]
pub struct PairingPreEffectRefusalParamsOverrides {
    /// Optional replacement [`PairingPreEffectDisposition`].
    pub disposition: Option<PairingPreEffectDisposition>,
    /// Optional replacement [`PairingPreEffectRefusalDetail`].
    pub detail: Option<PairingPreEffectRefusalDetail>,
    /// Optional replacement move-only [`PairingRecoverableSingleUseInputs`].
    pub recoverable_inputs: Option<PairingRecoverableSingleUseInputs>,
}

/// Builds valid [`PairingPreEffectRefusalParams`] defaulting to `ValueRefusal` with `ReceiptFormRefusal` and `NoneSupplied`.
#[must_use]
pub fn build_pairing_pre_effect_refusal_params(
    overrides: PairingPreEffectRefusalParamsOverrides,
) -> PairingPreEffectRefusalParams {
    PairingPreEffectRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(PairingPreEffectDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
            }),
        recoverable_inputs: overrides
            .recoverable_inputs
            .unwrap_or(PairingRecoverableSingleUseInputs::NoneSupplied),
    }
}

/// Builds a real [`PairingStageError`] via [`PairingStageError::from_pre_effect_refusal`].
#[must_use]
pub fn build_pairing_stage_error(
    overrides: PairingPreEffectRefusalParamsOverrides,
) -> PairingStageError {
    PairingStageError::from_pre_effect_refusal(build_pairing_pre_effect_refusal_params(overrides))
}

/// Optional field overrides for [`build_pairing_pre_effect_member_error_params`] and [`build_pre_effect_member_pairing_stage_error`].
#[derive(Debug, Default)]
pub struct PairingPreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`PairingPreEffectDisposition`].
    pub disposition: Option<PairingPreEffectDisposition>,
    /// Optional replacement [`PairingFailedCapability`].
    pub failed_capability: Option<PairingFailedCapability>,
    /// Optional replacement [`PairingRecoveryAction`].
    pub recovery_action: Option<PairingRecoveryAction>,
    /// Optional replacement [`OpaquePairingMemberError`].
    pub member_source: Option<OpaquePairingMemberError>,
    /// Optional replacement move-only [`PairingRecoverableSingleUseInputs`].
    pub recoverable_inputs: Option<PairingRecoverableSingleUseInputs>,
}

/// Builds valid [`PairingPreEffectMemberErrorParams`] defaulting to `PreEffectFailure` carrying [`SyntheticPairingMemberError`].
#[must_use]
pub fn build_pairing_pre_effect_member_error_params(
    overrides: PairingPreEffectMemberErrorParamsOverrides,
) -> PairingPreEffectMemberErrorParams {
    PairingPreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PairingPreEffectDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PairingRecoveryAction::AbortAndStartFreshPairingSession),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides::default(),
            ))
        }),
        recoverable_inputs: overrides
            .recoverable_inputs
            .unwrap_or(PairingRecoverableSingleUseInputs::NoneSupplied),
    }
}

/// Builds a real [`PairingStageError`] via [`PairingStageError::from_pre_effect_member_error`].
#[must_use]
pub fn build_pre_effect_member_pairing_stage_error(
    overrides: PairingPreEffectMemberErrorParamsOverrides,
) -> PairingStageError {
    PairingStageError::from_pre_effect_member_error(build_pairing_pre_effect_member_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_pairing_post_custody_member_error_params`] and [`build_post_custody_member_pairing_stage_error`].
#[derive(Debug, Default)]
pub struct PairingPostCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`PairingPostCustodyDisposition`].
    pub disposition: Option<PairingPostCustodyDisposition>,
    /// Optional replacement [`PairingFailedCapability`].
    pub failed_capability: Option<PairingFailedCapability>,
    /// Optional replacement [`PairingRecoveryAction`].
    pub recovery_action: Option<PairingRecoveryAction>,
    /// Optional replacement [`OpaquePairingMemberError`].
    pub member_source: Option<OpaquePairingMemberError>,
}

/// Builds valid [`PairingPostCustodyMemberErrorParams`] defaulting to `SettledPostEffect` carrying [`SyntheticPairingMemberError`].
#[must_use]
pub fn build_pairing_post_custody_member_error_params(
    overrides: PairingPostCustodyMemberErrorParamsOverrides,
) -> PairingPostCustodyMemberErrorParams {
    PairingPostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PairingPostCustodyDisposition::SettledPostEffect),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PairingFailedCapability::IdempotencyCustodyGuard),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Builds a real [`PairingStageError`] via [`PairingStageError::from_post_custody_member_error`].
#[must_use]
pub fn build_post_custody_member_pairing_stage_error(
    overrides: PairingPostCustodyMemberErrorParamsOverrides,
) -> PairingStageError {
    PairingStageError::from_post_custody_member_error(
        build_pairing_post_custody_member_error_params(overrides),
    )
}

/// Optional field overrides for [`build_pairing_replay_or_claim_refusal_params`] and [`build_replay_or_claim_pairing_stage_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingReplayOrClaimRefusalParamsOverrides {
    /// Optional replacement [`PairingPreEffectDisposition`].
    pub disposition: Option<PairingPreEffectDisposition>,
    /// Optional replacement [`PairingNonRecoverableRefusalDetail`].
    pub detail: Option<PairingNonRecoverableRefusalDetail>,
}

/// Builds valid [`PairingReplayOrClaimRefusalParams`] defaulting to `ValueRefusal` with `ReplayedFailure`.
#[must_use]
pub fn build_pairing_replay_or_claim_refusal_params(
    overrides: PairingReplayOrClaimRefusalParamsOverrides,
) -> PairingReplayOrClaimRefusalParams {
    PairingReplayOrClaimRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(PairingPreEffectDisposition::ValueRefusal),
        detail: overrides.detail.unwrap_or_else(|| {
            PairingNonRecoverableRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }
        }),
    }
}

/// Builds a real [`PairingStageError`] via [`PairingStageError::from_settled_replay_or_claim_refusal`].
#[must_use]
pub fn build_replay_or_claim_pairing_stage_error(
    overrides: PairingReplayOrClaimRefusalParamsOverrides,
) -> PairingStageError {
    PairingStageError::from_settled_replay_or_claim_refusal(
        build_pairing_replay_or_claim_refusal_params(overrides),
    )
}

/// Optional field overrides for [`build_pairing_stage_error_parts`].
#[derive(Debug, Default)]
pub struct PairingStageErrorPartsOverrides {
    /// Optional replacement [`PairingStageDisposition`].
    pub disposition: Option<PairingStageDisposition>,
    /// Optional replacement [`PairingFailedCapability`].
    pub failed_capability: Option<PairingFailedCapability>,
    /// Optional replacement [`PairingRecoveryAction`].
    pub recovery_action: Option<PairingRecoveryAction>,
    /// Optional replacement [`PairingStageCause`].
    pub cause: Option<PairingStageCause>,
    /// Optional replacement move-only [`PairingRecoverableSingleUseInputs`].
    pub recoverable_inputs: Option<PairingRecoverableSingleUseInputs>,
}

/// Builds valid [`PairingStageErrorParts`] defaulting to a `PreEffectFailure` carrying [`SyntheticPairingMemberError`] and `NoneSupplied`.
#[must_use]
pub fn build_pairing_stage_error_parts(
    overrides: PairingStageErrorPartsOverrides,
) -> PairingStageErrorParts {
    PairingStageErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(PairingStageDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PairingRecoveryAction::AbortAndStartFreshPairingSession),
        cause: overrides.cause.unwrap_or_else(|| {
            PairingStageCause::MemberSource(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides::default(),
            )))
        }),
        recoverable_inputs: overrides
            .recoverable_inputs
            .unwrap_or(PairingRecoverableSingleUseInputs::NoneSupplied),
    }
}
