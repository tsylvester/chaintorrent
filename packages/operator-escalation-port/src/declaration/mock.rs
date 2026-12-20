//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for plan parameters, member declarations, custody summaries, protocol anchors, diagnostic contexts, and compensation steps.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PaymentAssetId,
    PaymentAssetIdConstructorParamsOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_compatibility_suite_id,
    build_deployment_id, build_entitlement_id, build_interval_index, build_parameter_set_digest,
    build_payment_asset_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonceConstructorParamsOverrides, build_caip2_chain_id, build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    build_handshake_key_commitment,
};
use protocol_products::merkle_commitment::{
    MerkleObjectRole, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalatedDurableJobState, EscalationCompatibilityStatus, EscalationCrashRepetition,
    EscalationInheritedProperty, EscalationProtocolProfile, MIN_ESCALATION_ATTEMPT_COUNT,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInnerDependencyKind, OperatorEscalationInputSlot, OperatorRecoveryAction,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use super::interface_forms_and_products::{
    CompensationStepSummary, ContentCommitmentAnchor, CustodiedMaterialSummary,
    EscalationDiagnosticContext, EscalationOutputFieldInheritance, EscalationReplayWitness,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationMemberDeclaration,
    OperatorEscalationMemberDeclarationParams, OperatorEscalationPlanParams,
    OperatorEscalationTypedDeclarationParams, ProtocolEscalationAnchor,
};

pub(super) const DEFAULT_CORRELATION_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_STAGE_DIGEST_BYTE: u8 = 0x22;
pub(super) const DEFAULT_COMPENSATION_STEP_DIGEST_BYTE: u8 = 0x44;
pub(super) const DEFAULT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_ESCALATED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;
pub(super) const DEFAULT_RECORDED_AT_UNIX_MILLIS: u64 = 1_700_000_006_000;
pub(super) const DEFAULT_EVM_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_CHAIN_PQ_CHAIN_ID: u64 = 512_001;

/// Optional field overrides for [`build_escalation_output_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationOutputFieldInheritanceOverrides {
    /// Optional replacement source [`OperatorEscalationInputSlot`].
    pub source_slot: Option<OperatorEscalationInputSlot>,
    /// Optional replacement inherited [`EscalationInheritedProperty`].
    pub property: Option<EscalationInheritedProperty>,
}

/// Builds a valid [`EscalationOutputFieldInheritance`] defaulting to `(IncidentAlert, IncidentKind)`.
#[must_use]
pub fn build_escalation_output_field_inheritance(
    overrides: EscalationOutputFieldInheritanceOverrides,
) -> EscalationOutputFieldInheritance {
    EscalationOutputFieldInheritance {
        source_slot: overrides
            .source_slot
            .unwrap_or(OperatorEscalationInputSlot::IncidentAlert),
        property: overrides
            .property
            .unwrap_or(EscalationInheritedProperty::IncidentKind),
    }
}

/// Optional field overrides for [`build_operator_escalation_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationPlanParamsOverrides {
    /// Optional replacement expected [`OperatorEscalationIncidentKind`].
    pub expected_incident_kind: Option<OperatorEscalationIncidentKind>,
    /// Optional replacement expected [`EscalationProtocolProfile`].
    pub expected_protocol_profile: Option<EscalationProtocolProfile>,
}

/// Builds a valid [`OperatorEscalationPlanParams`] defaulting to `(UnresolvableLease, HostOnly)`.
#[must_use]
pub fn build_operator_escalation_plan_params(
    overrides: OperatorEscalationPlanParamsOverrides,
) -> OperatorEscalationPlanParams {
    OperatorEscalationPlanParams {
        expected_incident_kind: overrides
            .expected_incident_kind
            .unwrap_or(OperatorEscalationIncidentKind::UnresolvableLease),
        expected_protocol_profile: overrides
            .expected_protocol_profile
            .unwrap_or(EscalationProtocolProfile::HostOnly),
    }
}

/// Optional field overrides for [`build_operator_escalation_member_declaration_params`] and [`build_operator_escalation_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationMemberDeclarationParamsOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`].
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement accepted alert-form set.
    pub accepted_incident_alert_forms: Option<BTreeSet<OperatorEscalationAlertFormDescriptor>>,
    /// Optional replacement `requires_cross_slot_relation` flag (`false` by default).
    pub requires_cross_slot_relation: Option<bool>,
    /// Optional replacement `declared_inner_dependencies` set (`BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)` by default).
    pub declared_inner_dependencies: Option<BTreeSet<OperatorEscalationInnerDependencyKind>>,
    /// Optional replacement `performs_irreversible_side_effect` flag (`true` by default).
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement [`OperatorEscalationFinalityMode`] (`Resumable` by default).
    pub finality_mode: Option<OperatorEscalationFinalityMode>,
    /// Optional replacement [`EscalationCrashRepetition`] (`KeyDeduplicated` by default).
    pub crash_repetition: Option<EscalationCrashRepetition>,
    /// Optional replacement `can_fail_after_plan_admission` flag (`true` by default).
    pub can_fail_after_plan_admission: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect` flag (`false` by default).
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`OperatorEscalationMemberDeclarationParams`] defaulting to [`OperatorEscalationIdentifier::canonical_declaration_params`].
#[must_use]
pub fn build_operator_escalation_member_declaration_params(
    overrides: OperatorEscalationMemberDeclarationParamsOverrides,
) -> OperatorEscalationMemberDeclarationParams {
    let identifier = overrides
        .identifier
        .unwrap_or(OperatorEscalationIdentifier::Ipc);
    let canonical = identifier.canonical_declaration_params();
    OperatorEscalationMemberDeclarationParams {
        identifier,
        accepted_incident_alert_forms: overrides
            .accepted_incident_alert_forms
            .unwrap_or(canonical.accepted_incident_alert_forms),
        requires_cross_slot_relation: overrides
            .requires_cross_slot_relation
            .unwrap_or(canonical.requires_cross_slot_relation),
        declared_inner_dependencies: overrides
            .declared_inner_dependencies
            .unwrap_or(canonical.declared_inner_dependencies),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(canonical.performs_irreversible_side_effect),
        finality_mode: overrides.finality_mode.unwrap_or(canonical.finality_mode),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(canonical.crash_repetition),
        can_fail_after_plan_admission: overrides
            .can_fail_after_plan_admission
            .unwrap_or(canonical.can_fail_after_plan_admission),
        refusal_can_follow_own_effect: overrides
            .refusal_can_follow_own_effect
            .unwrap_or(canonical.refusal_can_follow_own_effect),
    }
}

/// Builds a validated [`OperatorEscalationMemberDeclaration`] via [`OperatorEscalationMemberDeclaration::try_new`].
#[must_use]
pub fn build_operator_escalation_member_declaration(
    overrides: OperatorEscalationMemberDeclarationParamsOverrides,
) -> OperatorEscalationMemberDeclaration {
    OperatorEscalationMemberDeclaration::try_new(
        build_operator_escalation_member_declaration_params(overrides),
    )
    .expect("built OperatorEscalationMemberDeclarationParams satisfy Resumable member invariants")
}

/// Optional field overrides for [`build_operator_escalation_typed_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationTypedDeclarationParamsOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`] (`Ipc` by default).
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement guaranteed primary accepted [`OperatorEscalationAlertFormDescriptor`] (`HostProcessUnresolvableLease` by default).
    pub primary_accepted_alert_form: Option<OperatorEscalationAlertFormDescriptor>,
    /// Optional replacement additional accepted [`OperatorEscalationAlertFormDescriptor`] set (all remaining `ALL` forms by default).
    pub additional_accepted_alert_forms: Option<BTreeSet<OperatorEscalationAlertFormDescriptor>>,
    /// Optional replacement `declared_inner_dependencies` set (`BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)` by default).
    pub declared_inner_dependencies: Option<BTreeSet<OperatorEscalationInnerDependencyKind>>,
    /// Optional replacement [`EscalationCrashRepetition`] (`KeyDeduplicated` by default).
    pub crash_repetition: Option<EscalationCrashRepetition>,
    /// Optional replacement `can_fail_after_plan_admission` flag (`true` by default).
    pub can_fail_after_plan_admission: Option<bool>,
}

/// Builds valid [`OperatorEscalationTypedDeclarationParams`] defaulting to canonical `Ipc` `Resumable` parameters accepting all six alert forms and declaring `{IdempotencyStore, ProcessClock}`.
#[must_use]
pub fn build_operator_escalation_typed_declaration_params(
    overrides: OperatorEscalationTypedDeclarationParamsOverrides,
) -> OperatorEscalationTypedDeclarationParams {
    let primary_accepted_alert_form = overrides
        .primary_accepted_alert_form
        .unwrap_or(OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease);
    let additional_accepted_alert_forms =
        overrides
            .additional_accepted_alert_forms
            .unwrap_or_else(|| {
                let mut rest = BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL);
                rest.remove(&primary_accepted_alert_form);
                rest
            });
    OperatorEscalationTypedDeclarationParams {
        identifier: overrides
            .identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        primary_accepted_alert_form,
        additional_accepted_alert_forms,
        declared_inner_dependencies: overrides
            .declared_inner_dependencies
            .unwrap_or_else(|| BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(EscalationCrashRepetition::KeyDeduplicated),
        can_fail_after_plan_admission: overrides.can_fail_after_plan_admission.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_content_commitment_anchor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContentCommitmentAnchorOverrides {
    /// Optional replacement [`MerkleObjectRole`].
    pub object_role: Option<MerkleObjectRole>,
    /// Optional replacement [`MerkleRoot`].
    pub merkle_root: Option<MerkleRoot>,
}

/// Builds a valid [`ContentCommitmentAnchor`] defaulting to `(Plaintext, CtMerkle512_4kV1)`.
#[must_use]
pub fn build_content_commitment_anchor(
    overrides: ContentCommitmentAnchorOverrides,
) -> ContentCommitmentAnchor {
    ContentCommitmentAnchor {
        object_role: overrides.object_role.unwrap_or(MerkleObjectRole::Plaintext),
        merkle_root: overrides
            .merkle_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_custodied_material_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodiedMaterialSummaryOverrides {
    /// Optional replacement `custodied_secret_form` (`Some(WrappingKey { declared_byte_length: 32 })` by default).
    pub custodied_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `custodied_single_use_form` (`Some(PublicUnscoped { SignedIntent, 128 })` by default).
    pub custodied_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `content_commitment` (`Some(build_content_commitment_anchor)` by default).
    pub content_commitment: Option<Option<ContentCommitmentAnchor>>,
}

/// Builds a valid secret-free [`CustodiedMaterialSummary`] carrying `CustodyProtected` and `PublicUnscoped` descriptors.
#[must_use]
pub fn build_custodied_material_summary(
    overrides: CustodiedMaterialSummaryOverrides,
) -> CustodiedMaterialSummary {
    CustodiedMaterialSummary {
        custodied_secret_form: overrides.custodied_secret_form.unwrap_or(Some(
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        )),
        custodied_single_use_form: overrides.custodied_single_use_form.unwrap_or(Some(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 128,
            },
        )),
        content_commitment: overrides.content_commitment.unwrap_or_else(|| {
            Some(build_content_commitment_anchor(
                ContentCommitmentAnchorOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_protocol_escalation_anchor`], [`build_evm_protocol_escalation_anchor`], and [`build_chain_pq_protocol_escalation_anchor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolEscalationAnchorOverrides {
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `compatibility_suite_id`.
    pub compatibility_suite_id: Option<Option<CompatibilitySuiteId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `principal_id`.
    pub principal_id: Option<Option<PrincipalId>>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<Option<EntitlementId>>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<Option<IntervalIndex>>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement `payment_asset_id`.
    pub payment_asset_id: Option<Option<PaymentAssetId>>,
    /// Optional replacement `handshake_key_commitment`.
    pub handshake_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<Option<CredentialForm>>,
    /// Optional replacement `replay_witness`.
    pub replay_witness: Option<Option<EscalationReplayWitness>>,
}

fn build_anchor_for_profile(
    profile: EscalationProtocolProfile,
    overrides: ProtocolEscalationAnchorOverrides,
) -> ProtocolEscalationAnchor {
    let (default_ns, default_chain_id, principal_form, entitlement_form) = match profile {
        EscalationProtocolProfile::HostOnly | EscalationProtocolProfile::BaseEvm => (
            Caip2ChainNamespace::Eip155,
            DEFAULT_EVM_CHAIN_ID,
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
        ),
        EscalationProtocolProfile::ChainPq => (
            Caip2ChainNamespace::ChainPq,
            DEFAULT_CHAIN_PQ_CHAIN_ID,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
        ),
    };
    ProtocolEscalationAnchor {
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(default_ns),
                chain_id: Some(default_chain_id),
            })
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            Some(build_compatibility_suite_id(
                CompatibilitySuiteIdConstructorParamsOverrides::default(),
            ))
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))
        }),
        principal_id: overrides.principal_id.unwrap_or_else(|| {
            Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                view: None,
            }))
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            Some(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(entitlement_form),
                    view: None,
                },
            ))
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides::default(),
            ))
        }),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(Some(SettlementTierIdentifier::Soft)),
        payment_asset_id: overrides.payment_asset_id.unwrap_or_else(|| {
            Some(build_payment_asset_id(
                PaymentAssetIdConstructorParamsOverrides::default(),
            ))
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            Some(build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ))
        }),
        credential_form: overrides
            .credential_form
            .unwrap_or(Some(CredentialForm::C12MpCat5Asset)),
        replay_witness: overrides.replay_witness.unwrap_or_else(|| {
            Some(EscalationReplayWitness::AccountIntent {
                action_kind: IntentActionKind::Lock,
                intent_nonce: build_intent_nonce(IntentNonceConstructorParamsOverrides::default()),
            })
        }),
    }
}

/// Builds a valid [`ProtocolEscalationAnchor`] (`BaseEvm` profile defaults).
#[must_use]
pub fn build_protocol_escalation_anchor(
    overrides: ProtocolEscalationAnchorOverrides,
) -> ProtocolEscalationAnchor {
    build_evm_protocol_escalation_anchor(overrides)
}

/// Builds a valid `BaseEvm` [`ProtocolEscalationAnchor`] (`eip155`, `EvmBytes20` principal, `EvmUint256` entitlement).
#[must_use]
pub fn build_evm_protocol_escalation_anchor(
    overrides: ProtocolEscalationAnchorOverrides,
) -> ProtocolEscalationAnchor {
    build_anchor_for_profile(EscalationProtocolProfile::BaseEvm, overrides)
}

/// Builds a valid `ChainPq` [`ProtocolEscalationAnchor`] (`chainpq`, `ProtocolBytes64` principal and entitlement).
#[must_use]
pub fn build_chain_pq_protocol_escalation_anchor(
    overrides: ProtocolEscalationAnchorOverrides,
) -> ProtocolEscalationAnchor {
    build_anchor_for_profile(EscalationProtocolProfile::ChainPq, overrides)
}

/// Optional field overrides for [`build_escalation_diagnostic_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscalationDiagnosticContextOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `escalated_at_unix_millis`.
    pub escalated_at_unix_millis: Option<u64>,
    /// Optional replacement `attempt_count`.
    pub attempt_count: Option<u32>,
    /// Optional replacement `observed_settlement_fact`.
    pub observed_settlement_fact: Option<Option<ObservedSettlementFactKind>>,
    /// Optional replacement [`EscalatedCapabilityKind`].
    pub failed_capability: Option<EscalatedCapabilityKind>,
    /// Optional replacement [`DegradedDependencyKind`].
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`EscalationCompatibilityStatus`].
    pub compatibility_status: Option<EscalationCompatibilityStatus>,
    /// Optional replacement [`EscalatedDurableJobState`].
    pub durable_job_state: Option<EscalatedDurableJobState>,
    /// Optional replacement [`OperatorRecoveryAction`].
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional replacement [`CustodiedMaterialSummary`].
    pub custodied_material: Option<CustodiedMaterialSummary>,
}

/// Builds a valid [`EscalationDiagnosticContext`] (`UnresolvableLease`-compatible defaults).
#[must_use]
pub fn build_escalation_diagnostic_context(
    overrides: EscalationDiagnosticContextOverrides,
) -> EscalationDiagnosticContext {
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some(
                [DEFAULT_STAGE_DIGEST_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            ),
            issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
        })
    });
    let default_escalated = idempotency_key
        .issued_at_unix_millis()
        .max(DEFAULT_ESCALATED_AT_UNIX_MILLIS);
    EscalationDiagnosticContext {
        idempotency_key,
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        escalated_at_unix_millis: overrides
            .escalated_at_unix_millis
            .unwrap_or(default_escalated),
        attempt_count: overrides
            .attempt_count
            .unwrap_or(MIN_ESCALATION_ATTEMPT_COUNT),
        observed_settlement_fact: overrides
            .observed_settlement_fact
            .unwrap_or(Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled)),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(EscalatedCapabilityKind::FilesystemCommit),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalFilesystem),
        compatibility_status: overrides
            .compatibility_status
            .unwrap_or(EscalationCompatibilityStatus::SuiteAdmitted),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::InspectStoreRootPermissions),
        custodied_material: overrides.custodied_material.unwrap_or_else(|| {
            build_custodied_material_summary(CustodiedMaterialSummaryOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_compensation_step_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompensationStepSummaryOverrides {
    /// Optional replacement `SagaCompensation`-scoped [`StageIdempotencyKey`].
    pub step_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`EscalatedCapabilityKind`].
    pub failed_capability: Option<EscalatedCapabilityKind>,
    /// Optional replacement `observed_settlement_fact`.
    pub observed_settlement_fact: Option<Option<ObservedSettlementFactKind>>,
}

/// Builds a valid [`CompensationStepSummary`] sharing [`DEFAULT_CORRELATION_ID_BYTE`] under `IdempotencyScopeKind::SagaCompensation`.
#[must_use]
pub fn build_compensation_step_summary(
    overrides: CompensationStepSummaryOverrides,
) -> CompensationStepSummary {
    CompensationStepSummary {
        step_key: overrides.step_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                correlation_id: Some([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some(
                    [DEFAULT_COMPENSATION_STEP_DIGEST_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                ),
                issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
            })
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(EscalatedCapabilityKind::PackageManagerRedirect),
        observed_settlement_fact: overrides
            .observed_settlement_fact
            .unwrap_or(Some(ObservedSettlementFactKind::RevertedOnServiceState)),
    }
}
