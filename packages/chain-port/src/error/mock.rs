//! Reusable `test-support` [`SampleChainMemberError`], recovered single-use input builders, and `2`-of-`3` quorum refusal builders for [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU8;

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{ChainInputSlot, ChainOperation, MIN_QUORUM_ENDPOINT_COUNT};
use crate::ledger_views::{
    ChainIdentifier, SettlementReference, SettlementReferenceOverrides, build_settlement_reference,
};

use super::interface::ChainSingleUseInputSlot;
use super::interface_chain_error::{
    ChainRecoveredSingleUseInput, ChainRecoveredSingleUseInputConstructorParams,
    ChainSingleUseRecoverySlotError, ChainValidRecoveredSingleUseParams,
};
use super::interface_quorum::{
    ChainQuorumProofTarget, ChainQuorumRefusal, ChainQuorumRefusalConstructorParams,
    ChainQuorumRefusalDetail, ValidChainQuorumRefusal, ValidChainQuorumRefusalParams,
    VerifiedChainPqProofTarget, VerifiedChainPqProofTargetConstructorParams,
    VerifiedInsufficientQuorumAgreement, VerifiedInsufficientQuorumAgreementConstructorParams,
    VerifiedInsufficientSettlementTier, VerifiedInsufficientSettlementTierConstructorParams,
    VerifiedReorgReplacement, VerifiedReorgReplacementConstructorParams,
    VerifiedStaleQuorumReference, VerifiedStaleQuorumReferenceConstructorParams,
    ZeroReachableQuorumParams,
};

/// Deterministic sample concrete/adapter member error used to verify opaque member-source boxing and reference downcasting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleChainMemberError {
    /// Chain member that raised the sample error.
    pub member: ChainIdentifier,
    /// Cohesive read operation during which the sample error occurred.
    pub operation: ChainOperation,
    /// Deterministic error code distinguishing sample instances.
    pub code: u16,
}

impl std::fmt::Display for SampleChainMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample chain member `{}` failed during `{}` (code={})",
            self.member.name(),
            self.operation.name(),
            self.code
        )
    }
}

impl std::error::Error for SampleChainMemberError {}

/// Optional field overrides for [`build_sample_chain_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleChainMemberErrorOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub member: Option<ChainIdentifier>,
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement deterministic error code.
    pub code: Option<u16>,
}

/// Builds a deterministic [`SampleChainMemberError`] with documented defaults and field overrides.
#[must_use]
pub fn build_sample_chain_member_error(
    overrides: SampleChainMemberErrorOverrides,
) -> SampleChainMemberError {
    SampleChainMemberError {
        member: overrides.member.unwrap_or(ChainIdentifier::Base),
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::EvaluateAuthorization),
        code: overrides.code.unwrap_or(1_u16),
    }
}

pub(super) fn default_nonzero_quorum_endpoints() -> NonZeroU8 {
    NonZeroU8::new(MIN_QUORUM_ENDPOINT_COUNT)
        .expect("MIN_QUORUM_ENDPOINT_COUNT (3) is strictly positive")
}

pub(super) fn build_ct_merkle_root(fill_byte: u8) -> MerkleRoot {
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([fill_byte; 64]),
    })
}

pub(super) fn build_reference_for_chain(
    chain_identifier: ChainIdentifier,
    block_height: u64,
    settlement_tier: SettlementTierIdentifier,
) -> SettlementReference {
    build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(chain_identifier),
        block_height: Some(block_height),
        settlement_tier: Some(settlement_tier),
        ..SettlementReferenceOverrides::default()
    })
}

/// Optional field overrides for [`build_chain_recovered_single_use_input_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainRecoveredSingleUseInputConstructorParamsOverrides {
    /// Optional replacement [`ChainInputSlot`].
    pub input_slot: Option<ChainInputSlot>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`ChainRecoveredSingleUseInputConstructorParams`] targeting [`ChainInputSlot::ResourceEstimationTarget`].
#[must_use]
pub fn build_chain_recovered_single_use_input_constructor_params(
    overrides: ChainRecoveredSingleUseInputConstructorParamsOverrides,
) -> ChainRecoveredSingleUseInputConstructorParams {
    ChainRecoveredSingleUseInputConstructorParams {
        input_slot: overrides
            .input_slot
            .unwrap_or(ChainInputSlot::ResourceEstimationTarget),
        wrapper: overrides.wrapper.unwrap_or_else(|| {
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_chain_valid_recovered_single_use_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainValidRecoveredSingleUseParamsOverrides {
    /// Optional replacement narrowed [`ChainSingleUseInputSlot`].
    pub input_slot: Option<ChainSingleUseInputSlot>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`ChainValidRecoveredSingleUseParams`].
#[must_use]
pub fn build_chain_valid_recovered_single_use_params(
    overrides: ChainValidRecoveredSingleUseParamsOverrides,
) -> ChainValidRecoveredSingleUseParams {
    ChainValidRecoveredSingleUseParams {
        input_slot: overrides
            .input_slot
            .unwrap_or(ChainSingleUseInputSlot::ResourceEstimationTarget),
        wrapper: overrides.wrapper.unwrap_or_else(|| {
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_chain_recovered_single_use_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainRecoveredSingleUseInputOverrides {
    /// Optional replacement [`ChainInputSlot`].
    pub input_slot: Option<ChainInputSlot>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds a validated move-only [`ChainRecoveredSingleUseInput`].
#[must_use]
pub fn build_chain_recovered_single_use_input(
    overrides: ChainRecoveredSingleUseInputOverrides,
) -> ChainRecoveredSingleUseInput {
    ChainRecoveredSingleUseInput::try_new(
        build_chain_recovered_single_use_input_constructor_params(
            ChainRecoveredSingleUseInputConstructorParamsOverrides {
                input_slot: overrides.input_slot,
                wrapper: overrides.wrapper,
            },
        ),
    )
    .expect("built ChainRecoveredSingleUseInputConstructorParams target ResourceEstimationTarget")
}

/// Optional field overrides for [`build_chain_single_use_recovery_slot_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainSingleUseRecoverySlotErrorOverrides {
    /// Optional replacement non-single-use [`ChainInputSlot`].
    pub rejected_slot: Option<ChainInputSlot>,
    /// Optional replacement unconsumed move-only [`SingleUseWrapper`].
    pub unconsumed: Option<SingleUseWrapper>,
}

/// Builds a validated move-only [`ChainSingleUseRecoverySlotError`] returning `unconsumed` intact.
#[must_use]
pub fn build_chain_single_use_recovery_slot_error(
    overrides: ChainSingleUseRecoverySlotErrorOverrides,
) -> ChainSingleUseRecoverySlotError {
    let rejected_slot = overrides
        .rejected_slot
        .unwrap_or(ChainInputSlot::SingleAttemptContext);
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
    });
    ChainRecoveredSingleUseInput::try_new(ChainRecoveredSingleUseInputConstructorParams {
        input_slot: rejected_slot,
        wrapper: unconsumed,
    })
    .expect_err("built ChainSingleUseRecoverySlotError rejected_slot refuses single-use artifacts")
}

/// Optional field overrides for [`build_zero_reachable_quorum_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ZeroReachableQuorumParamsOverrides {
    /// Optional replacement nonzero configured endpoint count.
    pub configured_endpoint_count: Option<NonZeroU8>,
}

/// Builds valid [`ZeroReachableQuorumParams`].
#[must_use]
pub fn build_zero_reachable_quorum_params(
    overrides: ZeroReachableQuorumParamsOverrides,
) -> ZeroReachableQuorumParams {
    ZeroReachableQuorumParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or_else(default_nonzero_quorum_endpoints),
    }
}

/// Optional field overrides for [`build_verified_insufficient_quorum_agreement_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientQuorumAgreementConstructorParamsOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement reachable endpoint count.
    pub reachable_endpoint_count: Option<u8>,
    /// Optional replacement highest agreement count.
    pub highest_agreement_count: Option<u8>,
}

/// Builds valid [`VerifiedInsufficientQuorumAgreementConstructorParams`] (`3` configured, `1` reachable, `1` agreeing).
#[must_use]
pub fn build_verified_insufficient_quorum_agreement_constructor_params(
    overrides: VerifiedInsufficientQuorumAgreementConstructorParamsOverrides,
) -> VerifiedInsufficientQuorumAgreementConstructorParams {
    VerifiedInsufficientQuorumAgreementConstructorParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
        reachable_endpoint_count: overrides.reachable_endpoint_count.unwrap_or(1_u8),
        highest_agreement_count: overrides.highest_agreement_count.unwrap_or(1_u8),
    }
}

/// Optional field overrides for [`build_verified_insufficient_quorum_agreement`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientQuorumAgreementOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement reachable endpoint count.
    pub reachable_endpoint_count: Option<u8>,
    /// Optional replacement highest agreement count.
    pub highest_agreement_count: Option<u8>,
}

/// Builds a validated [`VerifiedInsufficientQuorumAgreement`].
#[must_use]
pub fn build_verified_insufficient_quorum_agreement(
    overrides: VerifiedInsufficientQuorumAgreementOverrides,
) -> VerifiedInsufficientQuorumAgreement {
    VerifiedInsufficientQuorumAgreement::try_new(
        build_verified_insufficient_quorum_agreement_constructor_params(
            VerifiedInsufficientQuorumAgreementConstructorParamsOverrides {
                configured_endpoint_count: overrides.configured_endpoint_count,
                reachable_endpoint_count: overrides.reachable_endpoint_count,
                highest_agreement_count: overrides.highest_agreement_count,
            },
        ),
    )
    .expect("built VerifiedInsufficientQuorumAgreementConstructorParams satisfy quorum bounds")
}

/// Optional field overrides for [`build_verified_chain_pq_proof_target_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqProofTargetConstructorParamsOverrides {
    /// Optional replacement `Chain_PQ` [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement `CtMerkle512_4kV1` [`ChainQuorumProofTarget`].
    pub proof_target: Option<ChainQuorumProofTarget>,
}

/// Builds valid [`VerifiedChainPqProofTargetConstructorParams`].
#[must_use]
pub fn build_verified_chain_pq_proof_target_constructor_params(
    overrides: VerifiedChainPqProofTargetConstructorParamsOverrides,
) -> VerifiedChainPqProofTargetConstructorParams {
    VerifiedChainPqProofTargetConstructorParams {
        reference: overrides.reference.unwrap_or_else(|| {
            build_reference_for_chain(
                ChainIdentifier::ChainPq,
                1_024,
                SettlementTierIdentifier::Soft,
            )
        }),
        proof_target: overrides.proof_target.unwrap_or_else(|| {
            ChainQuorumProofTarget::CtJmtStateRoot {
                state_root: build_ct_merkle_root(0x41_u8),
                proof_byte_length: 2_048,
            }
        }),
    }
}

/// Optional field overrides for [`build_verified_chain_pq_proof_target`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqProofTargetOverrides {
    /// Optional replacement `Chain_PQ` [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement `CtMerkle512_4kV1` [`ChainQuorumProofTarget`].
    pub proof_target: Option<ChainQuorumProofTarget>,
}

/// Builds a validated [`VerifiedChainPqProofTarget`].
#[must_use]
pub fn build_verified_chain_pq_proof_target(
    overrides: VerifiedChainPqProofTargetOverrides,
) -> VerifiedChainPqProofTarget {
    VerifiedChainPqProofTarget::try_new(build_verified_chain_pq_proof_target_constructor_params(
        VerifiedChainPqProofTargetConstructorParamsOverrides {
            reference: overrides.reference,
            proof_target: overrides.proof_target,
        },
    ))
    .expect(
        "built VerifiedChainPqProofTargetConstructorParams satisfy Chain_PQ CT-Merkle invariants",
    )
}

/// Optional field overrides for [`build_verified_stale_quorum_reference_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedStaleQuorumReferenceConstructorParamsOverrides {
    /// Optional replacement [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement observed age in seconds.
    pub observed_age_seconds: Option<u64>,
    /// Optional replacement `tau_soft` window in seconds.
    pub tau_soft_seconds: Option<u32>,
}

/// Builds valid [`VerifiedStaleQuorumReferenceConstructorParams`].
#[must_use]
pub fn build_verified_stale_quorum_reference_constructor_params(
    overrides: VerifiedStaleQuorumReferenceConstructorParamsOverrides,
) -> VerifiedStaleQuorumReferenceConstructorParams {
    let tau_soft_seconds = overrides.tau_soft_seconds.unwrap_or(300_u32);
    VerifiedStaleQuorumReferenceConstructorParams {
        reference: overrides.reference.unwrap_or_else(|| {
            build_reference_for_chain(ChainIdentifier::Base, 1_024, SettlementTierIdentifier::Soft)
        }),
        observed_age_seconds: overrides
            .observed_age_seconds
            .unwrap_or_else(|| u64::from(tau_soft_seconds).saturating_add(1)),
        tau_soft_seconds,
    }
}

/// Optional field overrides for [`build_verified_stale_quorum_reference`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedStaleQuorumReferenceOverrides {
    /// Optional replacement [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement observed age in seconds.
    pub observed_age_seconds: Option<u64>,
    /// Optional replacement `tau_soft` window in seconds.
    pub tau_soft_seconds: Option<u32>,
}

/// Builds a validated [`VerifiedStaleQuorumReference`].
#[must_use]
pub fn build_verified_stale_quorum_reference(
    overrides: VerifiedStaleQuorumReferenceOverrides,
) -> VerifiedStaleQuorumReference {
    VerifiedStaleQuorumReference::try_new(build_verified_stale_quorum_reference_constructor_params(
        VerifiedStaleQuorumReferenceConstructorParamsOverrides {
            reference: overrides.reference,
            observed_age_seconds: overrides.observed_age_seconds,
            tau_soft_seconds: overrides.tau_soft_seconds,
        },
    ))
    .expect("built VerifiedStaleQuorumReferenceConstructorParams satisfy tau_soft bounds")
}

/// Optional field overrides for [`build_verified_reorg_replacement_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedReorgReplacementConstructorParamsOverrides {
    /// Optional replacement superseded [`SettlementReference`].
    pub superseded_reference: Option<SettlementReference>,
    /// Optional replacement distinct same-chain replacement [`SettlementReference`].
    pub replacement_reference: Option<SettlementReference>,
}

/// Builds valid [`VerifiedReorgReplacementConstructorParams`].
#[must_use]
pub fn build_verified_reorg_replacement_constructor_params(
    overrides: VerifiedReorgReplacementConstructorParamsOverrides,
) -> VerifiedReorgReplacementConstructorParams {
    let superseded_reference = overrides.superseded_reference.unwrap_or_else(|| {
        build_reference_for_chain(ChainIdentifier::Base, 1_024, SettlementTierIdentifier::Soft)
    });
    let replacement_reference = overrides.replacement_reference.unwrap_or_else(|| {
        build_reference_for_chain(
            superseded_reference.chain_identifier(),
            superseded_reference.block_height().saturating_add(1),
            superseded_reference.settlement_tier(),
        )
    });
    VerifiedReorgReplacementConstructorParams {
        superseded_reference,
        replacement_reference,
    }
}

/// Optional field overrides for [`build_verified_reorg_replacement`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedReorgReplacementOverrides {
    /// Optional replacement superseded [`SettlementReference`].
    pub superseded_reference: Option<SettlementReference>,
    /// Optional replacement distinct same-chain replacement [`SettlementReference`].
    pub replacement_reference: Option<SettlementReference>,
}

/// Builds a validated [`VerifiedReorgReplacement`].
#[must_use]
pub fn build_verified_reorg_replacement(
    overrides: VerifiedReorgReplacementOverrides,
) -> VerifiedReorgReplacement {
    VerifiedReorgReplacement::try_new(build_verified_reorg_replacement_constructor_params(
        VerifiedReorgReplacementConstructorParamsOverrides {
            superseded_reference: overrides.superseded_reference,
            replacement_reference: overrides.replacement_reference,
        },
    ))
    .expect("built VerifiedReorgReplacementConstructorParams carry distinct same-chain references")
}

/// Optional field overrides for [`build_verified_insufficient_settlement_tier_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientSettlementTierConstructorParamsOverrides {
    /// Optional replacement [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement required minimum [`SettlementTierIdentifier`].
    pub required_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`VerifiedInsufficientSettlementTierConstructorParams`].
#[must_use]
pub fn build_verified_insufficient_settlement_tier_constructor_params(
    overrides: VerifiedInsufficientSettlementTierConstructorParamsOverrides,
) -> VerifiedInsufficientSettlementTierConstructorParams {
    VerifiedInsufficientSettlementTierConstructorParams {
        reference: overrides.reference.unwrap_or_else(|| {
            build_reference_for_chain(
                ChainIdentifier::Base,
                1_024,
                SettlementTierIdentifier::Included,
            )
        }),
        required_minimum_tier: overrides
            .required_minimum_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_verified_insufficient_settlement_tier`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientSettlementTierOverrides {
    /// Optional replacement [`SettlementReference`].
    pub reference: Option<SettlementReference>,
    /// Optional replacement required minimum [`SettlementTierIdentifier`].
    pub required_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds a validated [`VerifiedInsufficientSettlementTier`].
#[must_use]
pub fn build_verified_insufficient_settlement_tier(
    overrides: VerifiedInsufficientSettlementTierOverrides,
) -> VerifiedInsufficientSettlementTier {
    VerifiedInsufficientSettlementTier::try_new(
        build_verified_insufficient_settlement_tier_constructor_params(
            VerifiedInsufficientSettlementTierConstructorParamsOverrides {
                reference: overrides.reference,
                required_minimum_tier: overrides.required_minimum_tier,
            },
        ),
    )
    .expect("built VerifiedInsufficientSettlementTierConstructorParams fail minimum tier")
}

/// Optional field overrides for [`build_valid_chain_quorum_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidChainQuorumRefusalParamsOverrides {
    /// Optional replacement compile-time-valid [`ValidChainQuorumRefusal`].
    pub refusal: Option<ValidChainQuorumRefusal>,
}

/// Builds valid [`ValidChainQuorumRefusalParams`].
#[must_use]
pub fn build_valid_chain_quorum_refusal_params(
    overrides: ValidChainQuorumRefusalParamsOverrides,
) -> ValidChainQuorumRefusalParams {
    ValidChainQuorumRefusalParams {
        refusal: overrides.refusal.unwrap_or_else(|| {
            ValidChainQuorumRefusal::InsufficientAgreement {
                chain_identifier: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                counts: build_verified_insufficient_quorum_agreement(
                    VerifiedInsufficientQuorumAgreementOverrides::default(),
                ),
            }
        }),
    }
}

/// Optional field overrides for [`build_chain_quorum_refusal_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainQuorumRefusalConstructorParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`ChainQuorumRefusalDetail`].
    pub detail: Option<ChainQuorumRefusalDetail>,
}

/// Builds valid [`ChainQuorumRefusalConstructorParams`] aligned across `Base` and `ChainPq`.
#[must_use]
pub fn build_chain_quorum_refusal_constructor_params(
    overrides: ChainQuorumRefusalConstructorParamsOverrides,
) -> ChainQuorumRefusalConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ChainQuorumRefusalConstructorParams {
        chain_identifier,
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::CurrentSettlementReference),
        detail: overrides.detail.unwrap_or(
            ChainQuorumRefusalDetail::InsufficientReachableAgreement {
                configured_endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
                reachable_endpoint_count: 1_u8,
                highest_agreement_count: 1_u8,
            },
        ),
    }
}

/// Optional field overrides for [`build_chain_quorum_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainQuorumRefusalOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`ChainQuorumRefusalDetail`].
    pub detail: Option<ChainQuorumRefusalDetail>,
}

/// Builds a validated [`ChainQuorumRefusal`] across `Base` and `ChainPq`.
#[must_use]
pub fn build_chain_quorum_refusal(overrides: ChainQuorumRefusalOverrides) -> ChainQuorumRefusal {
    ChainQuorumRefusal::try_new(build_chain_quorum_refusal_constructor_params(
        ChainQuorumRefusalConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            operation: overrides.operation,
            detail: overrides.detail,
        },
    ))
    .expect("built ChainQuorumRefusalConstructorParams satisfy quorum refusal invariants")
}
