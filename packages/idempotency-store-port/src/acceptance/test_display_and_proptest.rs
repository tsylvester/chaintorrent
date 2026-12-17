//! Unit tests proving secret-free `Display` formatting across all 27 [`IdempotencyStoreCompositionRefusal`] variants, thread-safety bounds, function-mock behavior, and multi-sample `proptest` payload conformance in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, ObservedSettlementFactKind,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor, SingleUseScope,
};
use proptest::proptest;
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreInputFormOverrides,
    IdempotencyStoreOperationKind, build_idempotency_namespace, build_idempotency_store_input_form,
    build_lease_duration_bounds, build_retention_bounds,
};

use super::accept_idempotency_store_forms;
use super::interface::{AcceptIdempotencyStoreFormsFn, IdempotencyStoreCompositionRefusal};
use super::mock::{
    build_idempotency_store_acceptance_deps, build_idempotency_store_acceptance_params,
    build_idempotency_store_acceptance_payload, mock_accept_idempotency_store_forms,
};
use super::mock_proptest::{
    arb_idempotency_store_acceptance_payload, arb_idempotency_store_operation_slot_forms,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: every closed IdempotencyStoreCompositionRefusal variant formats non-empty secret-free diagnostic text from canonical identifier spellings, namespace text, closed form descriptors, and numeric bounds, with Error::source() == None and Send + Sync + 'static bounds.
/// Arrange: all 27 closed IdempotencyStoreCompositionRefusal variants paired with their expected canonical diagnostic substrings.
/// Act: format each variant through std::fmt::Display and inspect std::error::Error::source().
/// Assert: every formatted message contains its expected canonical spelling or bound substring, is non-empty, and reports source() == None.
#[test]
fn composition_refusal_formats_all_twenty_seven_variants_with_secret_free_canonical_spellings() {
    // Arrange
    assert_send_sync_static::<IdempotencyStoreCompositionRefusal>();
    let namespace = build_idempotency_namespace(Default::default());
    let lease_bounds = build_lease_duration_bounds(Default::default());
    let retention_bounds = build_retention_bounds(Default::default());
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 0,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 0,
        },
    };
    let cases = [
        (
            IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder {
                member: IdempotencyStoreIdentifier::Redb,
                table_kind: IdempotencyRecordTableKind::SagaRuns,
            },
            "saga_runs",
        ),
        (
            IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder {
                member: IdempotencyStoreIdentifier::Redb,
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            },
            "purge_expired_records",
        ),
        (
            IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds {
                member: IdempotencyStoreIdentifier::Redb,
                bounds: lease_bounds,
                requested_millis: 50,
            },
            "redb",
        ),
        (
            IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds {
                member: IdempotencyStoreIdentifier::Redb,
                bounds: retention_bounds,
                requested_millis: 500,
            },
            "500",
        ),
        (
            IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch {
                input_operation: IdempotencyStoreOperationKind::RenewStageLease,
                slot_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            },
            "renew_stage_lease",
        ),
        (
            IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch {
                input_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                slot_table: IdempotencyRecordTableKind::SagaRuns,
            },
            "stage_leases_and_outcomes",
        ),
        (
            IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch {
                input_form: Box::new(build_idempotency_store_input_form(Default::default())),
                slot_input_form: Box::new(build_idempotency_store_input_form(
                    IdempotencyStoreInputFormOverrides {
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        ..Default::default()
                    },
                )),
            },
            "acquire_stage_lease",
        ),
        (
            IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder {
                namespace: namespace.clone(),
                operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
            },
            namespace.as_str(),
        ),
        (
            IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder {
                namespace: namespace.clone(),
                table_kind: IdempotencyRecordTableKind::SagaRuns,
            },
            "saga_runs",
        ),
        (
            IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            "saga_run",
        ),
        (
            IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds {
                actual_count: 0,
                max_count: 8,
            },
            "8",
        ),
        (
            IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds {
                slot_index: 2,
                actual_bytes: 0,
                max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
            "slot 2",
        ),
        (
            IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds {
                slot_index: 1,
                secret_form,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            },
            "piece_group_key",
        ),
        (
            IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
                slot_index: 0,
                single_use_form,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            "identity_signing_key",
        ),
        (
            IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds {
                min_count: 1,
                max_count: 8,
                actual_count: 0,
            },
            "1..=8",
        ),
        (
            IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden {
                slot_index: 3,
                material_kind: SecretMaterialKind::DecryptedCredential,
                custody_class: SecretCustodyClass::MemoryOnly,
            },
            "decrypted_credential",
        ),
        (
            IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
                signer_scheme: SignatureSchemeId::Secp256k1,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            "secp256k1",
        ),
        (
            IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch {
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            },
            "ct_merkle_512_4k_v1",
        ),
        (
            IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch {
                expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                actual_mode: None,
            },
            "rotation_counter",
        ),
        (
            IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch {
                slot_index: 0,
                expected_scope: IdentityScope::Asset,
                actual_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
            "asset_scope",
        ),
        (
            IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch {
                slot_index: 1,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::EntitlementScope,
            },
            "entitlement_scope",
        ),
        (
            IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch {
                first_slot_index: 0,
                first_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                offending_slot_index: 1,
                offending_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            PrincipalIdFormDescriptor::EvmBytes20.name(),
        ),
        (
            IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                slot_index: 0,
                custody_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                deduplication_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                caip2_namespace: Some(Caip2ChainNamespace::Eip155),
            },
            "eip155",
        ),
        (
            IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                required_minimum_tier: SettlementTierIdentifier::Hard,
                declared_minimum_tier: Some(SettlementTierIdentifier::Included),
            },
            "hard",
        ),
        (
            IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed {
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                actual_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            },
            "no_effect_observed",
        ),
        (
            IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling {
                actual_stages: 65,
                max_stages: 64,
            },
            "65",
        ),
        (
            IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds {
                actual_records: 0,
                max_records: 1_024,
            },
            "1024",
        ),
    ];

    // Act & Assert
    assert_eq!(cases.len(), 27);
    for (refusal, expected_substring) in cases {
        // Act
        let rendered = refusal.to_string();
        let cause = refusal.source();

        // Assert
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(expected_substring),
            "expected '{rendered}' to contain '{expected_substring}'"
        );
        assert!(cause.is_none());
    }
} // composition_refusal_formats_all_twenty_seven_variants_with_secret_free_canonical_spellings

/// Covers: XA-03, BRANCH-ACCEPT-ACQUIRE-STAGE-LEASE
/// Contract: mock_accept_idempotency_store_forms implements AcceptIdempotencyStoreFormsFn with zero extra parameters and returns an aligned namespace-bound output form.
/// Arrange: AcceptIdempotencyStoreFormsFn binding pointing to mock_accept_idempotency_store_forms and built deps, params, and payload.
/// Act: invoke mock_accept_idempotency_store_forms through the AcceptIdempotencyStoreFormsFn signature.
/// Assert: returns Ok(output_form) matching params.plan_params.namespace() and payload.operation_slots.operation_kind().
#[test]
fn mock_accept_idempotency_store_forms_conforms_to_production_function_signature() {
    // Arrange
    let mock_fn: AcceptIdempotencyStoreFormsFn = mock_accept_idempotency_store_forms;
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let expected_namespace = params.plan_params.namespace().clone();
    let payload = build_idempotency_store_acceptance_payload(Default::default());
    let expected_operation = payload.operation_slots.operation_kind();

    // Act
    let result = mock_fn(&deps, params, payload);

    // Assert
    assert!(result.is_ok());
    if let Ok(output_form) = result {
        assert_eq!(output_form.operation_kind(), expected_operation);
        assert_eq!(output_form.namespace(), &expected_namespace);
    }
} // mock_accept_idempotency_store_forms_conforms_to_production_function_signature

proptest! {
    /// Covers: XA-03, BRANCH-OPERATION-SLOTS-PROJECTIONS, BRANCH-ACCEPT-ACQUIRE-STAGE-LEASE, BRANCH-ACCEPT-RESUME-STAGE-BY-KEY, BRANCH-ACCEPT-RENEW-STAGE-LEASE, BRANCH-ACCEPT-SETTLE-STAGE-OUTCOME, BRANCH-ACCEPT-CLAIM-SINGLE-USE-OUTPUTS, BRANCH-ACCEPT-CHECKPOINT-SAGA-RUN, BRANCH-ACCEPT-LIST-LAPSED-RECORDS, BRANCH-ACCEPT-PURGE-EXPIRED-RECORDS
    /// Contract: multi-sample seeded proptest strategies arb_idempotency_store_operation_slot_forms and arb_idempotency_store_acceptance_payload emit aligned slot forms accepted by accept_idempotency_store_forms across all eight operation kinds and declared bound edges.
    /// Arrange: generated IdempotencyStoreOperationSlotForms and IdempotencyStoreAcceptancePayload samples paired with built full-capability member declaration and holder plan_params.
    /// Act: project to_input_form() on generated slot forms and invoke accept_idempotency_store_forms on generated payloads.
    /// Assert: projected input form agrees on operation_kind and target_table_kind, and accept_idempotency_store_forms returns Ok(output_form) bound to the holder namespace.
    #[test]
    fn proptest_generated_operation_slots_and_acceptance_payloads_pass_acceptance(
        slots in arb_idempotency_store_operation_slot_forms(),
        payload in arb_idempotency_store_acceptance_payload(),
    ) {
        // Arrange
        let deps = build_idempotency_store_acceptance_deps(Default::default());
        let params = build_idempotency_store_acceptance_params(Default::default());
        let expected_namespace = params.plan_params.namespace().clone();
        let expected_operation = payload.operation_slots.operation_kind();

        // Act
        let projected_input = slots.to_input_form();
        let outcome = accept_idempotency_store_forms(&deps, params, payload);

        // Assert
        assert_eq!(projected_input.operation_kind(), slots.operation_kind());
        assert_eq!(projected_input.target_table_kind(), slots.target_table_kind());
        assert!(outcome.is_ok());
        if let Ok(output_form) = outcome {
            assert_eq!(output_form.operation_kind(), expected_operation);
            assert_eq!(output_form.namespace(), &expected_namespace);
        }
    } // proptest_generated_operation_slots_and_acceptance_payloads_pass_acceptance
}
