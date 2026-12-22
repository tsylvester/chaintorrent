//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`] (with zero enum builders and zero `port_substitute`).

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, InputFingerprint, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_entitlement_id,
    build_interval_index, build_parameter_set_digest,
};

use crate::declaration::{
    DeliveryStageFinalityDeclaration, DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageFormDescriptor, DeliveryStageOperationKind, MintDeliveryFormOverrides,
    build_delivery_stage_finality_declaration, build_mint_delivery_form,
};

use super::interface::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStagePortParams,
    DeliveryStagePortPayload, DeliveryStageResumeByKeyRequest, DeliveryStageSettlementQuery,
};

pub use super::mock_inputs::{
    ArchiveEnvelopePickupInputOverrides, AssetScopeGrantInputOverrides,
    ChainedEnvelopeInputOverrides, IssuanceSecretHandoverInputOverrides,
    MintDeliveryInputOverrides, ParameterSetRetirementInputOverrides, ResaleTransferInputOverrides,
    SidecarAdditionInputOverrides, VoluntaryReplacementInputOverrides,
    build_archive_envelope_pickup_input, build_asset_scope_grant_input,
    build_chained_envelope_input, build_issuance_secret_handover_input, build_mint_delivery_input,
    build_parameter_set_retirement_input, build_resale_transfer_input,
    build_sidecar_addition_input, build_voluntary_replacement_input,
};
pub use super::mock_outputs::{
    ArchiveEnvelopePickupOutputOverrides, AssetScopeGrantOutputOverrides,
    IssuanceSecretHandoverOutputOverrides, MintDeliveryOutputOverrides,
    ParameterSetRetirementOutputOverrides, ResaleTransferOutputOverrides,
    SidecarAdditionOutputOverrides, VoluntaryReplacementOutputOverrides,
    build_archive_envelope_pickup_output, build_asset_scope_grant_output,
    build_issuance_secret_handover_output, build_mint_delivery_output,
    build_parameter_set_retirement_output, build_resale_transfer_output,
    build_sidecar_addition_output, build_voluntary_replacement_output,
};
pub use super::mock_snapshots::{
    DeliveryStageAbsentStatusOverrides, DeliveryStageObservedRefusalOverrides,
    DeliveryStagePendingStatusOverrides, DeliveryStageSagaHookReceiptOverrides,
    DeliveryStageSettledSnapshotOverrides, build_delivery_stage_absent_status,
    build_delivery_stage_observed_refusal, build_delivery_stage_pending_status,
    build_delivery_stage_saga_hook_receipt, build_delivery_stage_settled_snapshot,
};

/// Optional field overrides for [`build_delivery_stage_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStagePortParamsOverrides {
    /// Optional replacement closed delivery-operation form descriptor.
    pub selected_form: Option<DeliveryStageFormDescriptor>,
    /// Optional replacement admitted release compatibility-set form descriptor.
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement admitted compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement expected verifier form (`Some(None)` clears default).
    pub expected_verifier_form: Option<Option<VerifierForm>>,
    /// Optional replacement static finality declaration.
    pub finality: Option<DeliveryStageFinalityDeclaration>,
    /// Optional replacement `LC-11` delivery-only ownership guard flag.
    pub enforces_delivery_only_ownership_guard: Option<bool>,
}

/// Builds valid [`DeliveryStagePortParams`] aligned with `ChainPq` `UnchainedLnp22Cat5RegimeBAsset` mint defaults.
#[must_use]
pub fn build_delivery_stage_port_params(
    overrides: DeliveryStagePortParamsOverrides,
) -> DeliveryStagePortParams {
    DeliveryStagePortParams {
        selected_form: overrides.selected_form.unwrap_or_else(|| {
            DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
                MintDeliveryFormOverrides::default(),
            ))
        }),
        release_form: overrides
            .release_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        expected_verifier_form: overrides
            .expected_verifier_form
            .unwrap_or(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        finality: overrides.finality.unwrap_or_else(|| {
            build_delivery_stage_finality_declaration(
                DeliveryStageFinalityDeclarationOverrides::default(),
            )
        }),
        enforces_delivery_only_ownership_guard: overrides
            .enforces_delivery_only_ownership_guard
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_delivery_stage_resume_by_key_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageResumeByKeyRequestOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement entitlement identifier (`Some(None)` clears default).
    pub entitlement_id: Option<Option<EntitlementId>>,
    /// Optional replacement target interval index (`Some(None)` clears default).
    pub target_interval: Option<Option<IntervalIndex>>,
}

/// Builds a valid [`DeliveryStageResumeByKeyRequest`].
#[must_use]
pub fn build_delivery_stage_resume_by_key_request(
    overrides: DeliveryStageResumeByKeyRequestOverrides,
) -> DeliveryStageResumeByKeyRequest {
    DeliveryStageResumeByKeyRequest {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            Some(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            ))
        }),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: None,
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_delivery_stage_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStagePortPayloadOverrides {
    /// Optional replacement narrowed non-`SagaRun` execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement lease fencing token (`Some(None)` clears default).
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement secret-safe `64`-byte `KMAC256` input fingerprint (`Some(None)` clears default).
    pub input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement move-only invocation envelope.
    pub envelope: Option<DeliveryStageInvocationEnvelope>,
}

/// Builds a valid move-only [`DeliveryStagePortPayload`] defaulting to a fresh `Mint` delivery invocation.
#[must_use]
pub fn build_delivery_stage_port_payload(
    overrides: DeliveryStagePortPayloadOverrides,
) -> DeliveryStagePortPayload {
    DeliveryStagePortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| Some(FencingToken::initial())),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ))
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::Mint(Box::new(
                build_mint_delivery_input(MintDeliveryInputOverrides::default()),
            )))
        }),
    }
}

/// Optional field overrides for [`build_delivery_stage_settlement_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageSettlementQueryOverrides {
    /// Optional replacement narrowed non-`SagaRun` execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement input fingerprint (`Some(None)` clears default).
    pub input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement entitlement identifier (`Some(None)` clears default).
    pub entitlement_id: Option<Option<EntitlementId>>,
    /// Optional replacement target interval index (`Some(None)` clears default).
    pub target_interval: Option<Option<IntervalIndex>>,
    /// Optional replacement parameter set digest (`Some(None)` clears default).
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
}

/// Builds a valid read-only [`DeliveryStageSettlementQuery`].
#[must_use]
pub fn build_delivery_stage_settlement_query(
    overrides: DeliveryStageSettlementQueryOverrides,
) -> DeliveryStageSettlementQuery {
    DeliveryStageSettlementQuery {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ))
        }),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            Some(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            ))
        }),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: None,
                },
            ))
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))
        }),
    }
}
