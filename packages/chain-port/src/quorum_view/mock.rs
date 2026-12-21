//! Reusable `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders and re-exported [`mock_read_quorum_view`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use clock_port::call::CallClockDeps;
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockStagePlanParamsOverrides, FreshnessWindowBoundsOverrides, build_clock_stage_plan_params,
    build_freshness_window_bounds,
};
use protocol_products::deployment_identity::{
    EntitlementId, EntitlementIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_entitlement_id, build_principal_id,
};

use crate::call::{
    ChainCallDeps, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParamsOverrides,
    PRIMARY_CHAIN_ENDPOINT_INDEX, build_chain_endpoint_ordinal,
};
use crate::declaration::{
    ChainInputForms, ChainOperation, ChainStagePlanParams, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, MIN_QUORUM_ENDPOINT_COUNT,
    VerifyStateAndEventProofsInputFormsOverrides, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContext, ChainReadObservationContextOverrides,
    SettlementReference, SettlementReferenceOverrides, VerifiedChainProofBundle,
    build_chain_read_observation_context, build_settlement_reference,
};
use crate::port::{
    ReceiptEventFilterQuery, StateProofSlotQuery, StateProofSlotQueryOverrides,
    build_current_settlement_reference_output, build_state_proof_slot_query,
};

use super::interface::{
    BackwardClockRegressionDetail, ChainPqProofCompanion, LicenseWindowClampedExpiredDetail,
    MILLIS_PER_SECOND, QuorumEndpointDisposition, QuorumEndpointObservation,
    QuorumFreshnessEvidence, QuorumReadQuery, QuorumReferenceSelection, QuorumVerifiedOutput,
    ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload, ReadQuorumViewSuccessReturn,
};

pub use super::mock_fn::mock_read_quorum_view;

const DEFAULT_TAU_SOFT_SECONDS: u32 = 30_u32;
const DEFAULT_TAU_SOFT_MILLIS: u64 = 30_000_u64;

pub(super) fn default_three_endpoint_ordinals() -> BTreeSet<ChainEndpointOrdinal> {
    BTreeSet::from([
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(0_u8),
        }),
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(1_u8),
        }),
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(2_u8),
        }),
    ])
}

pub(super) fn default_three_endpoint_observations(
    head_height: u64,
) -> Vec<QuorumEndpointObservation> {
    default_three_endpoint_ordinals()
        .into_iter()
        .map(|endpoint_ordinal| QuorumEndpointObservation {
            endpoint_ordinal,
            disposition: QuorumEndpointDisposition::AgreedAtReference,
            observed_head_height: Some(head_height),
        })
        .collect()
}

pub(super) fn default_freshness_for_reference(
    reference: &SettlementReference,
    tau_soft_seconds: u32,
) -> QuorumFreshnessEvidence {
    let anchor_unix_millis = reference
        .block_timestamp_unix_seconds()
        .saturating_mul(MILLIS_PER_SECOND);
    let effective_window_millis = u64::from(tau_soft_seconds).saturating_mul(MILLIS_PER_SECOND);
    let observed_age_millis = 500_u64;
    let evaluated_unix_millis = anchor_unix_millis.saturating_add(observed_age_millis);
    QuorumFreshnessEvidence {
        anchor_unix_millis,
        evaluated_unix_millis,
        evaluated_monotonic_millis: 10_500_u64,
        observed_age_millis,
        observed_age_seconds: 1_u64,
        effective_tau_soft_seconds: tau_soft_seconds,
        effective_window_millis,
        view_expires_at_unix_millis: anchor_unix_millis.saturating_add(effective_window_millis),
    }
}

/// Optional field overrides for [`build_chain_pq_proof_companion`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainPqProofCompanionOverrides {
    /// Optional replacement `proof_plan_params`.
    pub proof_plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `proof_input_forms`.
    pub proof_input_forms: Option<ChainInputForms>,
    /// Optional replacement `state_slot_queries`.
    pub state_slot_queries: Option<Vec<StateProofSlotQuery>>,
    /// Optional replacement `event_log_queries`.
    pub event_log_queries: Option<Vec<ReceiptEventFilterQuery>>,
    /// Optional replacement `supplied_proof_bundle`.
    pub supplied_proof_bundle: Option<Option<VerifiedChainProofBundle>>,
}

/// Builds a valid `Chain_PQ` [`ChainPqProofCompanion`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_chain_pq_proof_companion(
    overrides: ChainPqProofCompanionOverrides,
) -> ChainPqProofCompanion {
    let proof_plan_params = overrides.proof_plan_params.unwrap_or_else(|| {
        build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
            operation: Some(ChainOperation::VerifyStateAndEventProofs),
            expected_chain: Some(ChainIdentifier::ChainPq),
            ..ChainStagePlanParamsOverrides::default()
        })
    });
    let proof_input_forms = overrides.proof_input_forms.unwrap_or_else(|| {
        ChainInputForms::VerifyStateAndEventProofs(build_verify_state_and_event_proofs_input_forms(
            VerifyStateAndEventProofsInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                reference_tier: Some(SettlementTierIdentifier::Soft),
                includes_ct_jmt_state_proofs: Some(true),
                includes_receipt_event_proofs: Some(false),
                ..VerifyStateAndEventProofsInputFormsOverrides::default()
            },
        ))
    });
    let state_slot_queries = overrides.state_slot_queries.unwrap_or_else(|| {
        vec![build_state_proof_slot_query(StateProofSlotQueryOverrides {
            account_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                ..PrincipalIdConstructorParamsOverrides::default()
            })),
            ..StateProofSlotQueryOverrides::default()
        })]
    });
    ChainPqProofCompanion {
        proof_plan_params,
        proof_input_forms,
        state_slot_queries,
        event_log_queries: overrides.event_log_queries.unwrap_or_default(),
        supplied_proof_bundle: overrides.supplied_proof_bundle.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_quorum_endpoint_observation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumEndpointObservationOverrides {
    /// Optional replacement `endpoint_ordinal`.
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement `disposition`.
    pub disposition: Option<QuorumEndpointDisposition>,
    /// Optional replacement `observed_head_height`.
    pub observed_head_height: Option<Option<u64>>,
}

/// Builds a valid [`QuorumEndpointObservation`] defaulting to primary endpoint `0` agreeing at height `150`.
#[must_use]
pub fn build_quorum_endpoint_observation(
    overrides: QuorumEndpointObservationOverrides,
) -> QuorumEndpointObservation {
    QuorumEndpointObservation {
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
                ordinal: Some(PRIMARY_CHAIN_ENDPOINT_INDEX),
            })
        }),
        disposition: overrides
            .disposition
            .unwrap_or(QuorumEndpointDisposition::AgreedAtReference),
        observed_head_height: overrides.observed_head_height.unwrap_or(Some(150_u64)),
    }
}

/// Optional field overrides for [`build_quorum_freshness_evidence`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumFreshnessEvidenceOverrides {
    /// Optional replacement `anchor_unix_millis`.
    pub anchor_unix_millis: Option<u64>,
    /// Optional replacement `evaluated_unix_millis`.
    pub evaluated_unix_millis: Option<u64>,
    /// Optional replacement `evaluated_monotonic_millis`.
    pub evaluated_monotonic_millis: Option<u64>,
    /// Optional replacement `observed_age_millis`.
    pub observed_age_millis: Option<u64>,
    /// Optional replacement `observed_age_seconds`.
    pub observed_age_seconds: Option<u64>,
    /// Optional replacement `effective_tau_soft_seconds`.
    pub effective_tau_soft_seconds: Option<u32>,
    /// Optional replacement `effective_window_millis`.
    pub effective_window_millis: Option<u64>,
    /// Optional replacement `view_expires_at_unix_millis`.
    pub view_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`QuorumFreshnessEvidence`] consistent with default `SettlementReference` and `30`s `τ_soft`.
#[must_use]
pub fn build_quorum_freshness_evidence(
    overrides: QuorumFreshnessEvidenceOverrides,
) -> QuorumFreshnessEvidence {
    let reference = build_settlement_reference(SettlementReferenceOverrides::default());
    let base = default_freshness_for_reference(&reference, DEFAULT_TAU_SOFT_SECONDS);
    QuorumFreshnessEvidence {
        anchor_unix_millis: overrides
            .anchor_unix_millis
            .unwrap_or(base.anchor_unix_millis),
        evaluated_unix_millis: overrides
            .evaluated_unix_millis
            .unwrap_or(base.evaluated_unix_millis),
        evaluated_monotonic_millis: overrides
            .evaluated_monotonic_millis
            .unwrap_or(base.evaluated_monotonic_millis),
        observed_age_millis: overrides
            .observed_age_millis
            .unwrap_or(base.observed_age_millis),
        observed_age_seconds: overrides
            .observed_age_seconds
            .unwrap_or(base.observed_age_seconds),
        effective_tau_soft_seconds: overrides
            .effective_tau_soft_seconds
            .unwrap_or(base.effective_tau_soft_seconds),
        effective_window_millis: overrides
            .effective_window_millis
            .unwrap_or(base.effective_window_millis),
        view_expires_at_unix_millis: overrides
            .view_expires_at_unix_millis
            .unwrap_or(base.view_expires_at_unix_millis),
    }
}

/// Optional field overrides for [`build_backward_clock_regression_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BackwardClockRegressionDetailOverrides {
    /// Optional replacement `chain`.
    pub chain: Option<ChainIdentifier>,
    /// Optional replacement `operation`.
    pub operation: Option<ChainOperation>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `reference_unix_millis`.
    pub reference_unix_millis: Option<u64>,
    /// Optional replacement `evaluated_unix_millis`.
    pub evaluated_unix_millis: Option<u64>,
    /// Optional replacement `backward_skew_millis`.
    pub backward_skew_millis: Option<u64>,
}

/// Builds a valid [`BackwardClockRegressionDetail`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_backward_clock_regression_detail(
    overrides: BackwardClockRegressionDetailOverrides,
) -> BackwardClockRegressionDetail {
    let reference = overrides.reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: overrides.chain,
            ..SettlementReferenceOverrides::default()
        })
    });
    let chain = overrides
        .chain
        .unwrap_or_else(|| reference.chain_identifier());
    let reference_unix_millis = overrides.reference_unix_millis.unwrap_or_else(|| {
        reference
            .block_timestamp_unix_seconds()
            .saturating_mul(MILLIS_PER_SECOND)
    });
    let backward_skew_millis = overrides.backward_skew_millis.unwrap_or(2_000_u64);
    let evaluated_unix_millis = overrides
        .evaluated_unix_millis
        .unwrap_or_else(|| reference_unix_millis.saturating_sub(backward_skew_millis));
    BackwardClockRegressionDetail {
        chain,
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::CurrentSettlementReference),
        reference,
        reference_unix_millis,
        evaluated_unix_millis,
        backward_skew_millis,
    }
}

/// Optional field overrides for [`build_license_window_clamped_expired_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LicenseWindowClampedExpiredDetailOverrides {
    /// Optional replacement `chain`.
    pub chain: Option<ChainIdentifier>,
    /// Optional replacement `operation`.
    pub operation: Option<ChainOperation>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<u64>,
    /// Optional replacement `evaluated_unix_millis`.
    pub evaluated_unix_millis: Option<u64>,
}

/// Builds a valid [`LicenseWindowClampedExpiredDetail`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_license_window_clamped_expired_detail(
    overrides: LicenseWindowClampedExpiredDetailOverrides,
) -> LicenseWindowClampedExpiredDetail {
    let reference = overrides.reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: overrides.chain,
            ..SettlementReferenceOverrides::default()
        })
    });
    let chain = overrides
        .chain
        .unwrap_or_else(|| reference.chain_identifier());
    let valid_until_unix_seconds = overrides.valid_until_unix_seconds.unwrap_or_else(|| {
        reference
            .block_timestamp_unix_seconds()
            .saturating_add(5_u64)
    });
    let evaluated_unix_millis = overrides.evaluated_unix_millis.unwrap_or_else(|| {
        valid_until_unix_seconds
            .saturating_mul(MILLIS_PER_SECOND)
            .saturating_add(1_000_u64)
    });
    let entitlement_id = overrides.entitlement_id.unwrap_or_else(|| {
        build_entitlement_id(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(chain.entitlement_form()),
            ..EntitlementIdConstructorParamsOverrides::default()
        })
    });
    LicenseWindowClampedExpiredDetail {
        chain,
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::EvaluateAuthorization),
        reference,
        entitlement_id,
        valid_until_unix_seconds,
        evaluated_unix_millis,
    }
}

/// Fieldless overrides struct for [`build_read_quorum_view_deps`] (omitting handed `chain_deps` and `clock_deps`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadQuorumViewDepsOverrides {}

/// Builds a valid [`ReadQuorumViewDeps`] taking handed `chain_deps` and `clock_deps` ahead of `_overrides`.
#[must_use]
pub fn build_read_quorum_view_deps(
    chain_deps: ChainCallDeps,
    clock_deps: CallClockDeps,
    _overrides: ReadQuorumViewDepsOverrides,
) -> ReadQuorumViewDeps {
    let ReadQuorumViewDepsOverrides {} = _overrides;
    ReadQuorumViewDeps {
        chain_deps,
        clock_deps,
    }
}

/// Optional field overrides for [`build_read_quorum_view_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadQuorumViewParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `input_forms`.
    pub input_forms: Option<ChainInputForms>,
    /// Optional replacement `clock_identifier`.
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional replacement `clock_plan_params`.
    pub clock_plan_params: Option<ClockStagePlanParams>,
    /// Optional replacement `tau_soft_seconds`.
    pub tau_soft_seconds: Option<u32>,
}

/// Builds a valid [`ReadQuorumViewParams`] defaulting to `Base`, `CurrentSettlementReference`, `OsClock` `FreshnessWindowCheck(30s)`, and `tau_soft_seconds = 30`.
#[must_use]
pub fn build_read_quorum_view_params(
    overrides: ReadQuorumViewParamsOverrides,
) -> ReadQuorumViewParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let tau_soft_seconds = overrides
        .tau_soft_seconds
        .unwrap_or(DEFAULT_TAU_SOFT_SECONDS);
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
            operation: Some(ChainOperation::CurrentSettlementReference),
            expected_chain: Some(chain_identifier),
            ..ChainStagePlanParamsOverrides::default()
        })
    });
    let input_forms = overrides.input_forms.unwrap_or_else(|| {
        ChainInputForms::CurrentSettlementReference(build_current_settlement_reference_input_forms(
            CurrentSettlementReferenceInputFormsOverrides {
                chain_identifier: Some(chain_identifier),
                ..CurrentSettlementReferenceInputFormsOverrides::default()
            },
        ))
    });
    let clock_plan_params = overrides.clock_plan_params.unwrap_or_else(|| {
        let window_millis = u64::from(tau_soft_seconds)
            .checked_mul(MILLIS_PER_SECOND)
            .unwrap_or(DEFAULT_TAU_SOFT_MILLIS);
        build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
            required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
            requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
                build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(window_millis),
                    stricter_local_cap_millis: Some(None),
                }),
            )),
        })
    });
    ReadQuorumViewParams {
        chain_identifier,
        plan_params,
        input_forms,
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_plan_params,
        tau_soft_seconds,
    }
}

/// Optional field overrides for [`build_read_quorum_view_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadQuorumViewPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference_selection`.
    pub reference_selection: Option<QuorumReferenceSelection>,
    /// Optional replacement `query`.
    pub query: Option<QuorumReadQuery>,
    /// Optional replacement `chain_pq_proof_companion`.
    pub chain_pq_proof_companion: Option<Option<ChainPqProofCompanion>>,
}

/// Builds a valid [`ReadQuorumViewPayload`] defaulting to a non-`SagaRun` keyed `Base` `DiscoverCommonHead` `SettlementHead` query.
#[must_use]
pub fn build_read_quorum_view_payload(
    overrides: ReadQuorumViewPayloadOverrides,
) -> ReadQuorumViewPayload {
    let observation_context = overrides.observation_context.unwrap_or_else(|| {
        let reference = build_settlement_reference(SettlementReferenceOverrides::default());
        let key_ts = reference
            .block_timestamp_unix_seconds()
            .saturating_mul(MILLIS_PER_SECOND);
        let stage_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                issued_at_unix_millis: Some(key_ts),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            });
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            settlement_reference: Some(reference),
            observed_at_unix_millis: Some(key_ts.saturating_add(500_u64)),
            stage_idempotency_key: Some(Some(stage_key)),
            ..ChainReadObservationContextOverrides::default()
        })
    });
    ReadQuorumViewPayload {
        observation_context,
        reference_selection: overrides.reference_selection.unwrap_or(
            QuorumReferenceSelection::DiscoverCommonHead {
                target_tier: SettlementTierIdentifier::Soft,
            },
        ),
        query: overrides.query.unwrap_or(QuorumReadQuery::SettlementHead),
        chain_pq_proof_companion: overrides.chain_pq_proof_companion.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_read_quorum_view_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadQuorumViewSuccessReturnOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `agreed_reference`.
    pub agreed_reference: Option<SettlementReference>,
    /// Optional replacement `configured_endpoint_count`.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement `reachable_endpoint_count`.
    pub reachable_endpoint_count: Option<u8>,
    /// Optional replacement `agreeing_ordinals`.
    pub agreeing_ordinals: Option<BTreeSet<ChainEndpointOrdinal>>,
    /// Optional replacement `endpoint_observations`.
    pub endpoint_observations: Option<Vec<QuorumEndpointObservation>>,
    /// Optional replacement `freshness`.
    pub freshness: Option<QuorumFreshnessEvidence>,
    /// Optional replacement `verified_chain_pq_proofs`.
    pub verified_chain_pq_proofs: Option<Option<VerifiedChainProofBundle>>,
    /// Optional replacement `verified_output`.
    pub verified_output: Option<QuorumVerifiedOutput>,
}

/// Builds a valid [`ReadQuorumViewSuccessReturn`] defaulting to `3`-of-`3` agreeing endpoints on `Base` `SettlementHead`.
#[must_use]
pub fn build_read_quorum_view_success_return(
    overrides: ReadQuorumViewSuccessReturnOverrides,
) -> ReadQuorumViewSuccessReturn {
    let agreed_reference = overrides.agreed_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: overrides.chain_identifier,
            ..SettlementReferenceOverrides::default()
        })
    });
    let chain_identifier = overrides
        .chain_identifier
        .unwrap_or_else(|| agreed_reference.chain_identifier());
    let agreeing_ordinals = overrides
        .agreeing_ordinals
        .unwrap_or_else(default_three_endpoint_ordinals);
    let endpoint_observations = overrides
        .endpoint_observations
        .unwrap_or_else(|| default_three_endpoint_observations(agreed_reference.block_height()));
    let freshness = overrides.freshness.unwrap_or_else(|| {
        default_freshness_for_reference(&agreed_reference, DEFAULT_TAU_SOFT_SECONDS)
    });
    let verified_output = overrides.verified_output.unwrap_or_else(|| {
        QuorumVerifiedOutput::SettlementHead(build_current_settlement_reference_output(
            crate::port::CurrentSettlementReferenceOutputOverrides {
                reference: Some(agreed_reference),
            },
        ))
    });
    ReadQuorumViewSuccessReturn {
        chain_identifier,
        agreed_reference,
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
        reachable_endpoint_count: overrides
            .reachable_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
        agreeing_ordinals,
        endpoint_observations,
        freshness,
        verified_chain_pq_proofs: overrides.verified_chain_pq_proofs.unwrap_or(None),
        verified_output,
    }
}
