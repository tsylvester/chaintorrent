//! Reusable `test-support` builders for `Base` fee estimates, `Chain_PQ` three-dimensional vector estimates, sponsorship allowance evaluations, resource estimates, and observation contexts.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalId;

use super::interface::{
    ChainIdentifier, PqStarkVerifierPosture, PqUtilityPrecompilePosture, SponsorshipQuotaStatus,
};
use super::interface_references_and_auth::SettlementReference;
use super::interface_resources_and_observation::{
    BaseFeeEstimate, BaseFeeEstimateConstructorParams, BaseSponsorshipAllowanceEvaluation,
    ChainMeteringEstimate, ChainPqSponsorshipAllowanceEvaluation, ChainPqVectorResourceEstimate,
    ChainPqVectorResourceEstimateConstructorParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, ChainResourceEstimate,
    ChainResourceEstimateConstructorParams, SingleUseObservationFingerprintParams,
    SponsorshipAllowanceChainNarrowing, SponsorshipAllowanceEvaluation,
    SponsorshipAllowanceEvaluationConstructorParams, ValidatedChainReadObservationContextParams,
    ValidatedChainResourceEstimateParams, ValidatedChainResourceMeteringBundle,
    VerifiedReferenceObservationClock, VerifiedReferenceObservationClockConstructorParams,
};
use super::mock::{
    BaseSettlementReferenceOverrides, SettlementReferenceOverrides,
    build_base_settlement_reference, build_principal_for_chain, build_settlement_reference,
    declare_copy_view_builder_from_params, declare_view_builder_from_params,
};

const DEFAULT_OBSERVATION_DIGEST_KEY: &[u8] = b"chaintorrent-test-observation-digest-key";
const DEFAULT_OBSERVATION_CONTEXT: &[u8] = b"chaintorrent-test-observation-context";

/// Builds valid [`BaseFeeEstimateConstructorParams`].
#[must_use]
pub fn build_base_fee_estimate_constructor_params(
    overrides: BaseFeeEstimateConstructorParamsOverrides,
) -> BaseFeeEstimateConstructorParams {
    let exec_gas_limit = overrides.exec_gas_limit.unwrap_or(150_000);
    let max_fee_per_gas_wei = overrides.max_fee_per_gas_wei.unwrap_or(2_000_000_000);
    let max_priority_fee_per_gas_wei = overrides
        .max_priority_fee_per_gas_wei
        .unwrap_or_else(|| max_fee_per_gas_wei.min(100_000_000));
    let l1_data_fee_ceiling_wei = overrides
        .l1_data_fee_ceiling_wei
        .unwrap_or(50_000_000_000_000);
    let computed_total = u128::from(exec_gas_limit)
        .saturating_mul(max_fee_per_gas_wei)
        .saturating_add(l1_data_fee_ceiling_wei);
    BaseFeeEstimateConstructorParams {
        exec_gas_limit,
        max_fee_per_gas_wei,
        max_priority_fee_per_gas_wei,
        l1_data_fee_ceiling_wei,
        total_fee_ceiling_wei: overrides.total_fee_ceiling_wei.unwrap_or(computed_total),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    BaseFeeEstimate,
    BaseFeeEstimateOverrides,
    build_base_fee_estimate,
    BaseFeeEstimateConstructorParamsOverrides,
    build_base_fee_estimate_constructor_params,
    "built BaseFeeEstimateConstructorParams satisfy EIP-1559 + L1 fee invariants",
    {
        /// Optional replacement `exec_gas_limit`.
        exec_gas_limit: u64,
        /// Optional replacement `max_fee_per_gas_wei`.
        max_fee_per_gas_wei: u128,
        /// Optional replacement `max_priority_fee_per_gas_wei`.
        max_priority_fee_per_gas_wei: u128,
        /// Optional replacement `l1_data_fee_ceiling_wei`.
        l1_data_fee_ceiling_wei: u128,
        /// Optional replacement `total_fee_ceiling_wei`.
        total_fee_ceiling_wei: u128,
    }
);

/// Builds valid [`ChainPqVectorResourceEstimateConstructorParams`].
#[must_use]
pub fn build_chain_pq_vector_resource_estimate_constructor_params(
    overrides: ChainPqVectorResourceEstimateConstructorParamsOverrides,
) -> ChainPqVectorResourceEstimateConstructorParams {
    let exec_gas = overrides.exec_gas.unwrap_or(250_000);
    let exec_gas_price_atomic = overrides.exec_gas_price_atomic.unwrap_or(10);
    let transient_witness_bytes = overrides.transient_witness_bytes.unwrap_or(36_864);
    let transient_witness_byte_price_atomic =
        overrides.transient_witness_byte_price_atomic.unwrap_or(2);
    let archive_bytes = overrides.archive_bytes.unwrap_or(16_384);
    let archive_byte_price_atomic = overrides.archive_byte_price_atomic.unwrap_or(5);
    let state_slot_count = overrides.state_slot_count.unwrap_or(2);
    let default_deposit = if state_slot_count == 0 {
        0
    } else {
        u128::from(state_slot_count).saturating_mul(10_000)
    };
    let refundable_state_slot_deposit_atomic = overrides
        .refundable_state_slot_deposit_atomic
        .unwrap_or(default_deposit);
    let computed_total = u128::from(exec_gas)
        .saturating_mul(exec_gas_price_atomic)
        .saturating_add(
            u128::from(transient_witness_bytes).saturating_mul(transient_witness_byte_price_atomic),
        )
        .saturating_add(u128::from(archive_bytes).saturating_mul(archive_byte_price_atomic))
        .saturating_add(refundable_state_slot_deposit_atomic);
    ChainPqVectorResourceEstimateConstructorParams {
        exec_gas,
        exec_gas_price_atomic,
        transient_witness_bytes,
        transient_witness_byte_price_atomic,
        archive_bytes,
        archive_byte_price_atomic,
        state_slot_count,
        refundable_state_slot_deposit_atomic,
        total_vector_fee_ceiling_atomic: overrides
            .total_vector_fee_ceiling_atomic
            .unwrap_or(computed_total),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    ChainPqVectorResourceEstimate,
    ChainPqVectorResourceEstimateOverrides,
    build_chain_pq_vector_resource_estimate,
    ChainPqVectorResourceEstimateConstructorParamsOverrides,
    build_chain_pq_vector_resource_estimate_constructor_params,
    "built ChainPqVectorResourceEstimateConstructorParams satisfy 3D vector fee invariants",
    {
        /// Optional replacement `exec_gas`.
        exec_gas: u64,
        /// Optional replacement `exec_gas_price_atomic`.
        exec_gas_price_atomic: u128,
        /// Optional replacement `transient_witness_bytes`.
        transient_witness_bytes: u64,
        /// Optional replacement `transient_witness_byte_price_atomic`.
        transient_witness_byte_price_atomic: u128,
        /// Optional replacement `archive_bytes`.
        archive_bytes: u64,
        /// Optional replacement `archive_byte_price_atomic`.
        archive_byte_price_atomic: u128,
        /// Optional replacement `state_slot_count`.
        state_slot_count: u32,
        /// Optional replacement `refundable_state_slot_deposit_atomic`.
        refundable_state_slot_deposit_atomic: u128,
        /// Optional replacement `total_vector_fee_ceiling_atomic`.
        total_vector_fee_ceiling_atomic: u128,
    }
);

/// Builds valid [`SponsorshipAllowanceEvaluationConstructorParams`].
#[must_use]
pub fn build_sponsorship_allowance_evaluation_constructor_params(
    overrides: SponsorshipAllowanceEvaluationConstructorParamsOverrides,
) -> SponsorshipAllowanceEvaluationConstructorParams {
    let requested_cost_units = overrides.requested_cost_units.unwrap_or(1_000);
    let window_global_spent_before = overrides.window_global_spent_before.unwrap_or(5_000);
    let window_global_budget_limit = overrides.window_global_budget_limit.unwrap_or(100_000);
    let outstanding_liability_before = overrides.outstanding_liability_before.unwrap_or(2_000);
    let max_outstanding_liability_limit =
        overrides.max_outstanding_liability_limit.unwrap_or(50_000);
    let identity_window_spent_before = overrides.identity_window_spent_before.unwrap_or(500);
    let identity_window_limit = overrides.identity_window_limit.unwrap_or(10_000);
    let computed_status = if window_global_spent_before.saturating_add(requested_cost_units)
        > window_global_budget_limit
    {
        SponsorshipQuotaStatus::GlobalWindowExhausted
    } else if outstanding_liability_before.saturating_add(requested_cost_units)
        > max_outstanding_liability_limit
    {
        SponsorshipQuotaStatus::LiabilityCeilingReached
    } else if identity_window_spent_before.saturating_add(requested_cost_units)
        > identity_window_limit
    {
        SponsorshipQuotaStatus::IdentityWindowExhausted
    } else {
        SponsorshipQuotaStatus::AdmittedWithinCap
    };
    SponsorshipAllowanceEvaluationConstructorParams {
        acting_principal: overrides
            .acting_principal
            .unwrap_or_else(|| build_principal_for_chain(ChainIdentifier::Base, 0x91)),
        requested_cost_units,
        window_global_spent_before,
        window_global_budget_limit,
        outstanding_liability_before,
        max_outstanding_liability_limit,
        identity_window_spent_before,
        identity_window_limit,
        quota_status: overrides.quota_status.unwrap_or(computed_status),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    SponsorshipAllowanceEvaluation,
    SponsorshipAllowanceEvaluationOverrides,
    build_sponsorship_allowance_evaluation,
    SponsorshipAllowanceEvaluationConstructorParamsOverrides,
    build_sponsorship_allowance_evaluation_constructor_params,
    "built SponsorshipAllowanceEvaluationConstructorParams satisfy cap invariants",
    {
        /// Optional replacement `acting_principal`.
        acting_principal: PrincipalId,
        /// Optional replacement `requested_cost_units`.
        requested_cost_units: u128,
        /// Optional replacement `window_global_spent_before`.
        window_global_spent_before: u128,
        /// Optional replacement `window_global_budget_limit`.
        window_global_budget_limit: u128,
        /// Optional replacement `outstanding_liability_before`.
        outstanding_liability_before: u128,
        /// Optional replacement `max_outstanding_liability_limit`.
        max_outstanding_liability_limit: u128,
        /// Optional replacement `identity_window_spent_before`.
        identity_window_spent_before: u128,
        /// Optional replacement `identity_window_limit`.
        identity_window_limit: u128,
        /// Optional replacement `quota_status`.
        quota_status: SponsorshipQuotaStatus,
    }
);

/// Optional field overrides for [`build_base_sponsorship_allowance_evaluation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BaseSponsorshipAllowanceEvaluationOverrides {
    /// Optional replacement `requested_cost_units`.
    pub requested_cost_units: Option<u128>,
    /// Optional replacement `window_global_spent_before`.
    pub window_global_spent_before: Option<u128>,
    /// Optional replacement `window_global_budget_limit`.
    pub window_global_budget_limit: Option<u128>,
}

/// Builds a narrowed [`BaseSponsorshipAllowanceEvaluation`].
#[must_use]
pub fn build_base_sponsorship_allowance_evaluation(
    overrides: BaseSponsorshipAllowanceEvaluationOverrides,
) -> BaseSponsorshipAllowanceEvaluation {
    let eval = build_sponsorship_allowance_evaluation(SponsorshipAllowanceEvaluationOverrides {
        acting_principal: Some(build_principal_for_chain(ChainIdentifier::Base, 0x91)),
        requested_cost_units: overrides.requested_cost_units,
        window_global_spent_before: overrides.window_global_spent_before,
        window_global_budget_limit: overrides.window_global_budget_limit,
        ..SponsorshipAllowanceEvaluationOverrides::default()
    });
    let narrowed = match eval.into_chain_narrowing() {
        SponsorshipAllowanceChainNarrowing::Base(narrowed) => Some(narrowed),
        SponsorshipAllowanceChainNarrowing::ChainPq(_) => None,
    };
    narrowed.expect("Base sponsorship evaluation narrows to Base")
}

/// Optional field overrides for [`build_chain_pq_sponsorship_allowance_evaluation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqSponsorshipAllowanceEvaluationOverrides {
    /// Optional replacement `requested_cost_units`.
    pub requested_cost_units: Option<u128>,
    /// Optional replacement `window_global_spent_before`.
    pub window_global_spent_before: Option<u128>,
    /// Optional replacement `window_global_budget_limit`.
    pub window_global_budget_limit: Option<u128>,
}

/// Builds a narrowed [`ChainPqSponsorshipAllowanceEvaluation`].
#[must_use]
pub fn build_chain_pq_sponsorship_allowance_evaluation(
    overrides: ChainPqSponsorshipAllowanceEvaluationOverrides,
) -> ChainPqSponsorshipAllowanceEvaluation {
    let eval = build_sponsorship_allowance_evaluation(SponsorshipAllowanceEvaluationOverrides {
        acting_principal: Some(build_principal_for_chain(ChainIdentifier::ChainPq, 0x92)),
        requested_cost_units: overrides.requested_cost_units,
        window_global_spent_before: overrides.window_global_spent_before,
        window_global_budget_limit: overrides.window_global_budget_limit,
        ..SponsorshipAllowanceEvaluationOverrides::default()
    });
    let narrowed = match eval.into_chain_narrowing() {
        SponsorshipAllowanceChainNarrowing::ChainPq(narrowed) => Some(narrowed),
        SponsorshipAllowanceChainNarrowing::Base(_) => None,
    };
    narrowed.expect("ChainPq sponsorship evaluation narrows to ChainPq")
}

/// Builds valid [`ChainResourceEstimateConstructorParams`].
#[must_use]
pub fn build_chain_resource_estimate_constructor_params(
    overrides: ChainResourceEstimateConstructorParamsOverrides,
) -> ChainResourceEstimateConstructorParams {
    let chain = match (
        overrides.settlement_reference.as_ref(),
        overrides.metering.as_ref(),
    ) {
        (Some(reference), _) => reference.chain_identifier(),
        (None, Some(metering)) => metering.chain_identifier(),
        (None, None) => ChainIdentifier::Base,
    };
    let settlement_reference = overrides.settlement_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(chain),
            ..SettlementReferenceOverrides::default()
        })
    });
    let metering = overrides.metering.unwrap_or_else(|| match chain {
        ChainIdentifier::Base => ChainMeteringEstimate::BaseEvm(build_base_fee_estimate(
            BaseFeeEstimateOverrides::default(),
        )),
        ChainIdentifier::ChainPq => {
            ChainMeteringEstimate::ChainPqVector(build_chain_pq_vector_resource_estimate(
                ChainPqVectorResourceEstimateOverrides::default(),
            ))
        }
    });
    let (def_util, def_stark) = match chain {
        ChainIdentifier::Base => (None, None),
        ChainIdentifier::ChainPq => (
            Some(PqUtilityPrecompilePosture::RetainedQrvm512Adapted),
            Some(PqStarkVerifierPosture::ReservedFutureSeamInactive),
        ),
    };
    ChainResourceEstimateConstructorParams {
        settlement_reference,
        metering,
        sponsorship_evaluation: overrides.sponsorship_evaluation.unwrap_or(None),
        pq_utility_precompile_posture: overrides.pq_utility_precompile_posture.unwrap_or(def_util),
        pq_stark_verifier_posture: overrides.pq_stark_verifier_posture.unwrap_or(def_stark),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    ChainResourceEstimate,
    ChainResourceEstimateOverrides,
    build_chain_resource_estimate,
    ChainResourceEstimateConstructorParamsOverrides,
    build_chain_resource_estimate_constructor_params,
    "built ChainResourceEstimateConstructorParams satisfy chain resource invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `metering`.
        metering: ChainMeteringEstimate,
        /// Optional replacement `sponsorship_evaluation`.
        sponsorship_evaluation: Option<SponsorshipAllowanceEvaluation>,
        /// Optional replacement `pq_utility_precompile_posture`.
        pq_utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
        /// Optional replacement `pq_stark_verifier_posture`.
        pq_stark_verifier_posture: Option<PqStarkVerifierPosture>,
    }
);

/// Optional field overrides for [`build_validated_chain_resource_estimate_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedChainResourceEstimateParamsOverrides {
    /// Optional replacement `bundle`.
    pub bundle: Option<ValidatedChainResourceMeteringBundle>,
}

/// Builds valid [`ValidatedChainResourceEstimateParams`].
#[must_use]
pub fn build_validated_chain_resource_estimate_params(
    overrides: ValidatedChainResourceEstimateParamsOverrides,
) -> ValidatedChainResourceEstimateParams {
    ValidatedChainResourceEstimateParams {
        bundle: overrides
            .bundle
            .unwrap_or_else(|| ValidatedChainResourceMeteringBundle::BaseEvm {
                settlement_reference: build_base_settlement_reference(
                    BaseSettlementReferenceOverrides::default(),
                ),
                fee_estimate: build_base_fee_estimate(BaseFeeEstimateOverrides::default()),
                sponsorship_evaluation: Some(build_base_sponsorship_allowance_evaluation(
                    BaseSponsorshipAllowanceEvaluationOverrides::default(),
                )),
            }),
    }
}

/// Builds valid [`VerifiedReferenceObservationClockConstructorParams`].
#[must_use]
pub fn build_verified_reference_observation_clock_constructor_params(
    overrides: VerifiedReferenceObservationClockConstructorParamsOverrides,
) -> VerifiedReferenceObservationClockConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let default_millis = settlement_reference
        .block_timestamp_unix_seconds()
        .saturating_mul(1_000)
        .saturating_add(500);
    VerifiedReferenceObservationClockConstructorParams {
        settlement_reference,
        observed_at_unix_millis: overrides.observed_at_unix_millis.unwrap_or(default_millis),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    VerifiedReferenceObservationClock,
    VerifiedReferenceObservationClockOverrides,
    build_verified_reference_observation_clock,
    VerifiedReferenceObservationClockConstructorParamsOverrides,
    build_verified_reference_observation_clock_constructor_params,
    "built VerifiedReferenceObservationClockConstructorParams satisfy monotonic clock bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `observed_at_unix_millis`.
        observed_at_unix_millis: u64,
    }
);

/// Builds valid [`ChainReadObservationContextConstructorParams`].
#[must_use]
pub fn build_chain_read_observation_context_constructor_params(
    overrides: ChainReadObservationContextConstructorParamsOverrides,
) -> ChainReadObservationContextConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let default_millis = settlement_reference
        .block_timestamp_unix_seconds()
        .saturating_mul(1_000)
        .saturating_add(500);
    ChainReadObservationContextConstructorParams {
        settlement_reference,
        observed_at_unix_millis: overrides.observed_at_unix_millis.unwrap_or(default_millis),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        fencing_token: overrides.fencing_token.unwrap_or(None),
        input_fingerprint: overrides.input_fingerprint.unwrap_or(None),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    ChainReadObservationContext,
    ChainReadObservationContextOverrides,
    build_chain_read_observation_context,
    ChainReadObservationContextConstructorParamsOverrides,
    build_chain_read_observation_context_constructor_params,
    "built ChainReadObservationContextConstructorParams satisfy observation bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `observed_at_unix_millis`.
        observed_at_unix_millis: u64,
        /// Optional replacement `stage_idempotency_key`.
        stage_idempotency_key: Option<StageIdempotencyKey>,
        /// Optional replacement `fencing_token`.
        fencing_token: Option<FencingToken>,
        /// Optional replacement `input_fingerprint`.
        input_fingerprint: Option<InputFingerprint>,
    }
);

/// Optional field overrides for [`build_validated_chain_read_observation_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedChainReadObservationContextParamsOverrides {
    /// Optional replacement `observation_clock`.
    pub observation_clock: Option<VerifiedReferenceObservationClock>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `input_fingerprint`.
    pub input_fingerprint: Option<Option<InputFingerprint>>,
}

/// Builds valid [`ValidatedChainReadObservationContextParams`].
#[must_use]
pub fn build_validated_chain_read_observation_context_params(
    overrides: ValidatedChainReadObservationContextParamsOverrides,
) -> ValidatedChainReadObservationContextParams {
    ValidatedChainReadObservationContextParams {
        observation_clock: overrides.observation_clock.unwrap_or_else(|| {
            build_verified_reference_observation_clock(
                VerifiedReferenceObservationClockOverrides::default(),
            )
        }),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        fencing_token: overrides.fencing_token.unwrap_or(None),
        input_fingerprint: overrides.input_fingerprint.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_single_use_observation_fingerprint_params`] (handed `target` taken ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseObservationFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` `digest_key` slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement public caller `context` slice.
    pub context: Option<&'a [u8]>,
}

/// Builds valid [`SingleUseObservationFingerprintParams`] borrowing the handed [`SingleUseWrapper`].
#[must_use]
pub fn build_single_use_observation_fingerprint_params<'a>(
    target: &'a SingleUseWrapper,
    overrides: SingleUseObservationFingerprintParamsOverrides<'a>,
) -> SingleUseObservationFingerprintParams<'a> {
    SingleUseObservationFingerprintParams {
        target,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_OBSERVATION_DIGEST_KEY),
        context: overrides.context.unwrap_or(DEFAULT_OBSERVATION_CONTEXT),
    }
}
