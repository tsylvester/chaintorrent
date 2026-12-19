//! Unaccepted `AcquireStageLease` slot-form descriptor test-case table for [`super::mock_consumer_bounds`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecordForm, InputFingerprintSlotForm,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, SagaRunProgressRecord, SagaRunProgressRecordOverrides,
    SagaStageProgressEntryOverrides, ServiceDeduplicationForm, SingleUseCustodySlotForm,
    build_saga_run_progress_record, build_saga_stage_progress_entry,
};

pub(super) fn build_acquire_slots(
    scope_kind: IdempotencyScopeKind,
    fingerprint_slots: Vec<InputFingerprintSlotForm>,
    custody_slots: Vec<SingleUseCustodySlotForm>,
    deduplication_form: Option<ServiceDeduplicationForm>,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> IdempotencyStoreOperationSlotForms {
    IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind,
        fingerprint_slots,
        custody_slots,
        deduplication_form,
        expected_outcome_form,
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    }
}

pub(super) fn build_refused_acquire_slot_cases(
    fp_forms: &[InputFingerprintSlotForm],
    outcome_form: &IdempotencyOutcomeRecordForm,
    max_fp: usize,
    max_custody: usize,
) -> Vec<IdempotencyStoreOperationSlotForms> {
    let default_dep = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    vec![
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![SingleUseCustodySlotForm::RawWrapper(
                SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    },
                },
            )],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![default_dep],
            Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::Secp256k1,
            }),
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![
                SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
                SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            ],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )],
            Some(ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            outcome_form.clone(),
        ),
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_forms.to_vec(),
            custody_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            )],
            deduplication_form: None,
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: Some(IdentityScope::Asset),
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_forms.to_vec(),
            custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: 32,
                    },
                },
            )],
            deduplication_form: None,
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: Some(IdentityScope::Asset),
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_forms.to_vec(),
            custody_slots: vec![default_dep],
            deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            }),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_forms.to_vec(),
            custody_slots: vec![default_dep],
            deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
            }),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_forms.to_vec(),
            custody_slots: vec![default_dep],
            deduplication_form: Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                minimum_tier: SettlementTierIdentifier::Included,
            }),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
        },
        build_acquire_slots(
            IdempotencyScopeKind::SagaRun,
            fp_forms.to_vec(),
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            Vec::new(),
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            vec![
                InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 256,
                };
                max_fp.saturating_add(1)
            ],
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: 0,
            }],
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH
                    .saturating_add(1),
            }],
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            vec![InputFingerprintSlotForm::SecretWrapperDigest {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: MAX_SECRET_BYTE_LENGTH.saturating_add(1),
                },
            }],
            vec![default_dep],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![SingleUseCustodySlotForm::RawWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
                },
            )],
            None,
            outcome_form.clone(),
        ),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            fp_forms.to_vec(),
            vec![default_dep; max_custody.saturating_add(1)],
            None,
            outcome_form.clone(),
        ),
    ]
}

pub(super) fn build_max_saga_progress_record(
    namespace: IdempotencyNamespace,
    max_stages: u16,
) -> SagaRunProgressRecord {
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x29_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x49_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let bounded_count = usize::from(max_stages).min(MAX_SAGA_STAGE_PROGRESS_ENTRIES);
    let compensable_stages = (0..bounded_count)
        .map(|idx| {
            let fill_byte = u8::try_from(idx.saturating_add(1)).unwrap_or(1_u8);
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::StageExecution),
                    correlation_id: Some(*run_key.correlation_id()),
                    stage_identity_digest: Some([fill_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(run_key.issued_at_unix_millis()),
                });
            build_saga_stage_progress_entry(SagaStageProgressEntryOverrides {
                topological_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                stage_key: Some(stage_key),
                ..Default::default()
            })
        })
        .collect();
    build_saga_run_progress_record(SagaRunProgressRecordOverrides {
        record_version: Some(SettlementOutcomeRecordVersion::V1),
        namespace: Some(namespace),
        run_key: Some(run_key),
        compensable_stages: Some(compensable_stages),
        ..Default::default()
    })
}
