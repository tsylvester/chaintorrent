//! Reusable `test-support` builders for proof-verification queries/structs, archive-recovery structs, and borrow-capable resource-estimation structs in [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParamsOverrides,
    build_principal_id,
};

use crate::declaration::{ChainOperation, ChainStagePlanParams, ResourceEstimationInputForm};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyOverrides, BaseSettlementReferenceOverrides,
    ChainIdentifier, ChainReadObservationContext, ChainReadObservationContextOverrides,
    ChainResourceEstimate, ChainResourceEstimateOverrides, RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeOverrides, SettlementReference, SettlementReferenceOverrides,
    VerifiedChainProofBundle, build_archive_envelope_lookup_key, build_base_settlement_reference,
    build_chain_read_observation_context, build_chain_resource_estimate,
    build_recovered_archive_envelope, build_settlement_reference,
};

use super::interface_catalog_and_proofs::{
    ChainProofVerificationOutcome, EstimateFeeAndResourcesOutput, EstimateFeeAndResourcesParams,
    EstimateFeeAndResourcesPayload, ReceiptEventFilterQuery, RecoverArchiveEnvelopeOutput,
    RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload, ResourceEstimationTarget,
    StateProofSlotQuery, VerifyStateAndEventProofsOutput, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};
use super::mock::default_plan_params_for_operation;

/// Optional field overrides for [`build_state_proof_slot_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StateProofSlotQueryOverrides {
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
    /// Optional replacement `64`-byte `storage_slot_key_64b`.
    pub storage_slot_key_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`StateProofSlotQuery`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_state_proof_slot_query(
    overrides: StateProofSlotQueryOverrides,
) -> StateProofSlotQuery {
    StateProofSlotQuery {
        account_principal: overrides.account_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        storage_slot_key_64b: overrides
            .storage_slot_key_64b
            .unwrap_or([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_receipt_event_filter_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReceiptEventFilterQueryOverrides {
    /// Optional replacement `emitting_contract`.
    pub emitting_contract: Option<PrincipalId>,
    /// Optional replacement `topic_filters`.
    pub topic_filters: Option<Vec<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid [`ReceiptEventFilterQuery`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_receipt_event_filter_query(
    overrides: ReceiptEventFilterQueryOverrides,
) -> ReceiptEventFilterQuery {
    ReceiptEventFilterQuery {
        emitting_contract: overrides.emitting_contract.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        topic_filters: overrides
            .topic_filters
            .unwrap_or_else(|| vec![[0x53_u8; BYTES64_IDENTIFIER_BYTES]]),
    }
}

/// Optional field overrides for [`build_verify_state_and_event_proofs_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`VerifyStateAndEventProofsParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_verify_state_and_event_proofs_params(
    overrides: VerifyStateAndEventProofsParamsOverrides,
) -> VerifyStateAndEventProofsParams {
    VerifyStateAndEventProofsParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::VerifyStateAndEventProofs)
        }),
    }
}

/// Optional field overrides for [`build_verify_state_and_event_proofs_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `state_slot_queries`.
    pub state_slot_queries: Option<Vec<StateProofSlotQuery>>,
    /// Optional replacement `event_log_queries`.
    pub event_log_queries: Option<Vec<ReceiptEventFilterQuery>>,
    /// Optional replacement `supplied_proof_bundle`.
    pub supplied_proof_bundle: Option<Option<VerifiedChainProofBundle>>,
}

/// Builds a valid [`VerifyStateAndEventProofsPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_verify_state_and_event_proofs_payload(
    overrides: VerifyStateAndEventProofsPayloadOverrides,
) -> VerifyStateAndEventProofsPayload {
    VerifyStateAndEventProofsPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        state_slot_queries: overrides.state_slot_queries.unwrap_or_default(),
        event_log_queries: overrides.event_log_queries.unwrap_or_else(|| {
            vec![build_receipt_event_filter_query(
                ReceiptEventFilterQueryOverrides::default(),
            )]
        }),
        supplied_proof_bundle: overrides.supplied_proof_bundle.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_verify_state_and_event_proofs_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsOutputOverrides {
    /// Optional replacement `verification`.
    pub verification: Option<ChainProofVerificationOutcome>,
}

/// Builds a valid [`VerifyStateAndEventProofsOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_verify_state_and_event_proofs_output(
    overrides: VerifyStateAndEventProofsOutputOverrides,
) -> VerifyStateAndEventProofsOutput {
    VerifyStateAndEventProofsOutput {
        verification: overrides.verification.unwrap_or_else(|| {
            ChainProofVerificationOutcome::BaseReceiptEvents {
                settlement_reference: build_base_settlement_reference(
                    BaseSettlementReferenceOverrides::default(),
                ),
                matched_event_count: 1,
            }
        }),
    }
}

/// Optional field overrides for [`build_recover_archive_envelope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopeParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`RecoverArchiveEnvelopeParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recover_archive_envelope_params(
    overrides: RecoverArchiveEnvelopeParamsOverrides,
) -> RecoverArchiveEnvelopeParams {
    RecoverArchiveEnvelopeParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::RecoverArchiveEnvelope)
        }),
    }
}

/// Optional field overrides for [`build_recover_archive_envelope_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopePayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `minimum_reference`.
    pub minimum_reference: Option<Option<SettlementReference>>,
    /// Optional replacement `lookup_key`.
    pub lookup_key: Option<ArchiveEnvelopeLookupKey>,
}

/// Builds a valid [`RecoverArchiveEnvelopePayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recover_archive_envelope_payload(
    overrides: RecoverArchiveEnvelopePayloadOverrides,
) -> RecoverArchiveEnvelopePayload {
    RecoverArchiveEnvelopePayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        minimum_reference: overrides.minimum_reference.unwrap_or_else(|| {
            Some(build_settlement_reference(
                SettlementReferenceOverrides::default(),
            ))
        }),
        lookup_key: overrides.lookup_key.unwrap_or_else(|| {
            build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_recover_archive_envelope_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopeOutputOverrides {
    /// Optional replacement `recovered_envelope`.
    pub recovered_envelope: Option<RecoveredArchiveEnvelope>,
}

/// Builds a valid [`RecoverArchiveEnvelopeOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recover_archive_envelope_output(
    overrides: RecoverArchiveEnvelopeOutputOverrides,
) -> RecoverArchiveEnvelopeOutput {
    RecoverArchiveEnvelopeOutput {
        recovered_envelope: overrides.recovered_envelope.unwrap_or_else(|| {
            build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_estimate_fee_and_resources_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EstimateFeeAndResourcesParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `input_form`.
    pub input_form: Option<ResourceEstimationInputForm>,
    /// Optional replacement `is_priced_settlement`.
    pub is_priced_settlement: Option<bool>,
}

/// Builds a valid [`EstimateFeeAndResourcesParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_estimate_fee_and_resources_params(
    overrides: EstimateFeeAndResourcesParamsOverrides,
) -> EstimateFeeAndResourcesParams {
    EstimateFeeAndResourcesParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::EstimateFeeAndResources)
        }),
        input_form: overrides.input_form.unwrap_or(
            ResourceEstimationInputForm::UnsignedIntentTranscript(
                ChainIdentifier::Base
                    .chain_forms_identifier()
                    .intent_transcript_form(),
            ),
        ),
        is_priced_settlement: overrides.is_priced_settlement.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_estimate_fee_and_resources_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EstimateFeeAndResourcesPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
}

/// Builds a valid [`EstimateFeeAndResourcesPayload`] taking the handed [`ResourceEstimationTarget`] ahead of field overrides.
#[must_use]
pub fn build_estimate_fee_and_resources_payload<'a>(
    target: ResourceEstimationTarget<'a>,
    overrides: EstimateFeeAndResourcesPayloadOverrides,
) -> EstimateFeeAndResourcesPayload<'a> {
    EstimateFeeAndResourcesPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        target,
    }
}

/// Optional field overrides for [`build_estimate_fee_and_resources_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EstimateFeeAndResourcesOutputOverrides {
    /// Optional replacement `resource_estimate`.
    pub resource_estimate: Option<ChainResourceEstimate>,
}

/// Builds a valid [`EstimateFeeAndResourcesOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_estimate_fee_and_resources_output(
    overrides: EstimateFeeAndResourcesOutputOverrides,
) -> EstimateFeeAndResourcesOutput {
    EstimateFeeAndResourcesOutput {
        resource_estimate: overrides.resource_estimate.unwrap_or_else(|| {
            build_chain_resource_estimate(ChainResourceEstimateOverrides::default())
        }),
    }
}
