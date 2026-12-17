//! Unit tests proving deduplication rotation authority, commitment scheme, replay-keying mode, issuance scope, chain-principal coherence, and settlement-tier checks in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormOverrides, InputFingerprintSlotForm,
    OutcomeOutputSlotDeclarationOverrides, ServiceDeduplicationForm, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};

use super::accept_idempotency_store_forms;
use super::interface::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};
use super::mock::{
    IdempotencyStoreAcceptancePayloadOverrides, build_idempotency_store_acceptance_deps,
    build_idempotency_store_acceptance_params, build_idempotency_store_acceptance_payload,
};

/// Covers: XA-03, BRANCH-NON-AUTHORITATIVE-ROTATION-DEDUPLICATION-SCHEME, BRANCH-ARTIFACT-COMMITMENT-SCHEME-MISMATCH, BRANCH-DEDUPLICATION-REPLAY-KEYING-MODE-MISMATCH
/// Contract: accept_idempotency_store_forms refuses non-ML-DSA-87 KeyRotationCounter deduplication schemes, mismatched or non-Merkle artifact commitment schemes, and mismatched or absent replay-keying modes.
/// Arrange: AcquireStageLease payloads carrying Secp256k1 KeyRotationCounter, Blake3Bao1k/HostScopedLabel against expected CtMerkle512_4kV1, IntentCounter against expected VoucherIdentifier, and HostScopedLabel against expected RotationCounter.
/// Act: invoke accept_idempotency_store_forms across all five deduplication mismatches.
/// Assert: returns NonAuthoritativeRotationDeduplicationScheme, ArtifactCommitmentSchemeMismatch, and DeduplicationReplayKeyingModeMismatch with exact expected and actual descriptors.
#[test]
fn accept_forms_refuses_rotation_authority_commitment_scheme_and_replay_keying_mismatches() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let fp = vec![InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 256,
    }];

    let non_auth_rotation =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    signer_scheme: SignatureSchemeId::Secp256k1,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let wrong_merkle =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let non_merkle =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let wrong_replay =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::ChainIntentNonce {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                required_minimum_settlement_tier: None,
            }),
        });
    let absent_replay =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp,
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
                expected_outcome_form: outcome_form,
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
                required_minimum_settlement_tier: None,
            }),
        });

    // Act
    let rotation_res = accept_idempotency_store_forms(&deps, params.clone(), non_auth_rotation);
    let wrong_merkle_res = accept_idempotency_store_forms(&deps, params.clone(), wrong_merkle);
    let non_merkle_res = accept_idempotency_store_forms(&deps, params.clone(), non_merkle);
    let wrong_replay_res = accept_idempotency_store_forms(&deps, params.clone(), wrong_replay);
    let absent_replay_res = accept_idempotency_store_forms(&deps, params, absent_replay);

    // Assert
    assert_eq!(
        rotation_res,
        Err(
            IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
                signer_scheme: SignatureSchemeId::Secp256k1,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            }
        )
    );
    assert_eq!(
        wrong_merkle_res,
        Err(
            IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch {
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            }
        )
    );
    assert_eq!(
        non_merkle_res,
        Err(
            IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch {
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: None,
            }
        )
    );
    assert_eq!(
        wrong_replay_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch {
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            }
        )
    );
    assert_eq!(
        absent_replay_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch {
                expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                actual_mode: None,
            }
        )
    );
} // accept_forms_refuses_rotation_authority_commitment_scheme_and_replay_keying_mismatches

/// Covers: XA-03, BRANCH-ISSUANCE-CUSTODY-IDENTITY-SCOPE-MISMATCH, BRANCH-RAW-CUSTODY-SINGLE-USE-SCOPE-MISMATCH
/// Contract: accept_idempotency_store_forms refuses cross-scope IssuanceSecret and scoped secret RawWrapper custody slots across the combined 0-based input and claim-once output custody sequence.
/// Arrange: AcquireStageLease with expected_issuance_scope = Some(IdentityScope::Asset), placing an Entitlement IssuanceSecret in a claim-once output slot (combined index 1) and an EntitlementScoped secret RawWrapper in input custody (index 0).
/// Act: invoke accept_idempotency_store_forms on both cross-scope payloads.
/// Assert: returns IssuanceCustodyIdentityScopeMismatch at combined slot_index 1 and RawCustodySingleUseScopeMismatch at slot_index 0.
#[test]
fn accept_forms_refuses_issuance_and_raw_custody_scope_mismatches_across_combined_sequence() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let fp = vec![InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 256,
    }];
    let asset_input = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let entitlement_issuance = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement;
    let outcome_with_entitlement_claim_once =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        single_use_custody_form: Some(None),
                    }),
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(entitlement_issuance),
                        )),
                    }),
                ],
            }),
        });
    let issuance_mismatch_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: vec![asset_input],
                deduplication_form: None,
                expected_outcome_form: outcome_with_entitlement_claim_once,
                expected_issuance_scope: Some(IdentityScope::Asset),
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let raw_scope_mismatch_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp,
                custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                    SingleUseFormDescriptor::EntitlementScoped {
                        secret_form: SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: 32,
                        },
                    },
                )],
                deduplication_form: None,
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
                expected_issuance_scope: Some(IdentityScope::Asset),
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });

    // Act
    let issuance_res =
        accept_idempotency_store_forms(&deps, params.clone(), issuance_mismatch_payload);
    let raw_res = accept_idempotency_store_forms(&deps, params, raw_scope_mismatch_payload);

    // Assert
    assert_eq!(
        issuance_res,
        Err(
            IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch {
                slot_index: 1,
                expected_scope: IdentityScope::Asset,
                actual_form: entitlement_issuance,
            }
        )
    );
    assert_eq!(
        raw_res,
        Err(
            IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch {
                slot_index: 0,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::EntitlementScope,
            }
        )
    );
} // accept_forms_refuses_issuance_and_raw_custody_scope_mismatches_across_combined_sequence

/// Covers: XA-03, BRANCH-CROSS-CHAIN-CUSTODY-PRINCIPAL-MISMATCH, BRANCH-DEDUPLICATION-PRINCIPAL-FORM-MISMATCH, BRANCH-DEPLOYMENT-SETTLEMENT-TIER-INSUFFICIENT
/// Contract: accept_idempotency_store_forms refuses mixed EvmBytes20 and ProtocolBytes64 intents/vouchers across AcquireStageLease/ResumeStageByKey/SettleStageOutcome/ClaimSingleUseOutputs, deduplication principal mismatches, and insufficient settlement tiers.
/// Arrange: mixed EvmBytes20 and ProtocolBytes64 custody sequences across all four stage operations, SignedIntent/ClaimVoucher against mismatched ChainIntentNonce/KeyRotationCounter deduplication forms, Included deduplication against required Soft finality, and HostScopedLabel deduplication against required Hard finality.
/// Act: invoke accept_idempotency_store_forms across all eight cross-chain and settlement-tier cases.
/// Assert: returns CrossChainCustodyPrincipalMismatch, DeduplicationPrincipalFormMismatch (with Some(Eip155) on SignedIntent and None on ClaimVoucher), and DeploymentSettlementTierInsufficient.
#[test]
fn accept_forms_refuses_cross_chain_principal_deduplication_principal_and_settlement_tier_mismatches()
 {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let fp = vec![InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 256,
    }];
    let evm_intent = SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let pq_voucher =
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::PqPureMlDsa87);
    let pq_claim_once_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(pq_voucher)),
                    },
                )],
            }),
        });
    let mixed_settle_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(evm_intent)),
                    }),
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(pq_voucher)),
                    }),
                ],
            }),
        });

    let cross_chain_cases = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp.clone(),
            custody_slots: vec![evm_intent],
            deduplication_form: None,
            expected_outcome_form: pq_claim_once_outcome.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: vec![evm_intent],
            expected_outcome_form: pq_claim_once_outcome,
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: mixed_settle_outcome,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind: IdempotencyScopeKind::StageExecution,
            claimed_output_slots: vec![evm_intent, pq_voucher],
        },
    ];

    for operation_slots in cross_chain_cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch {
                    first_slot_index: 0,
                    first_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    offending_slot_index: 1,
                    offending_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }
            )
        );
    }

    let base_outcome = build_idempotency_outcome_record_form(Default::default());
    let dedup_intent_mismatch =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: vec![evm_intent],
                deduplication_form: Some(ServiceDeduplicationForm::ChainIntentNonce {
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
                expected_outcome_form: base_outcome.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let dedup_voucher_mismatch =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: vec![pq_voucher],
                deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    signer_scheme: SignatureSchemeId::MlDsa87,
                }),
                expected_outcome_form: base_outcome.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let weak_tier_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    minimum_tier: SettlementTierIdentifier::Included,
                }),
                expected_outcome_form: base_outcome.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
            }),
        });
    let non_registry_tier_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp,
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
                expected_outcome_form: base_outcome,
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            }),
        });

    // Act
    let intent_dedup_res =
        accept_idempotency_store_forms(&deps, params.clone(), dedup_intent_mismatch);
    let voucher_dedup_res =
        accept_idempotency_store_forms(&deps, params.clone(), dedup_voucher_mismatch);
    let weak_tier_res = accept_idempotency_store_forms(&deps, params.clone(), weak_tier_payload);
    let non_registry_res = accept_idempotency_store_forms(&deps, params, non_registry_tier_payload);

    // Assert
    assert_eq!(
        intent_dedup_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                slot_index: 0,
                custody_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                deduplication_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                caip2_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        )
    );
    assert_eq!(
        voucher_dedup_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                slot_index: 0,
                custody_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                deduplication_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: None,
            }
        )
    );
    assert_eq!(
        weak_tier_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                required_minimum_tier: SettlementTierIdentifier::Soft,
                declared_minimum_tier: Some(SettlementTierIdentifier::Included),
            }
        )
    );
    assert_eq!(
        non_registry_res,
        Err(
            IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                required_minimum_tier: SettlementTierIdentifier::Hard,
                declared_minimum_tier: None,
            }
        )
    );
} // accept_forms_refuses_cross_chain_principal_deduplication_principal_and_settlement_tier_mismatches
