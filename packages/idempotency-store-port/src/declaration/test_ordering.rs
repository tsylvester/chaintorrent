//! Unit tests proving canonical closed-set and ordered-record `Ord` and `BTreeSet` reproducibility (`BRANCH-CLOSED-SET-ORDER@v2`) in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ClassifiedFencingCheck, ClassifiedNamespacedKey, IdempotencyOutcomeArmForm,
    IdempotencyRecordTableKind, IdempotencyStoreDomain, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    InputFingerprintSlotForm, MultiUseOutputCustodyMode, NamespacedFencingCheck,
    SagaEscalationState, SagaOperatorAlertState, SagaRunLifecycleState, SagaStageProgressState,
    ServiceDeduplicationForm, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidSagaLifecycleAndEscalation,
};
use super::mock::{IdempotencyNamespaceOverrides, build_idempotency_namespace};
use super::mock_keys_and_leases::{
    NamespacedRecordKeyOverrides, NamespacedSagaRunKeyOverrides, NamespacedStageKeyOverrides,
    build_namespaced_record_key, build_namespaced_saga_run_key, build_namespaced_stage_key,
};
use super::mock_lapsed_and_fencing::{
    FencingCheckFromRecordKeyParamsOverrides, NonCurrentFencingWitnessOverrides,
    build_fencing_check_from_record_key_params, build_non_current_fencing_witness,
};
use super::mock_records::{
    IdempotencyOutcomeRecordFormOverrides, OutcomeOutputSlotDeclarationOverrides,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use super::mock_saga_and_forms::{
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreInputFormOverrides,
    IdempotencyStoreOutputFormOverrides, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_declaration, build_idempotency_store_input_form,
    build_idempotency_store_output_form, build_idempotency_store_plan_params,
};

fn assert_all_slice_strict_order<T: Copy + Ord + std::fmt::Debug>(all: &[T], wire_of: fn(T) -> u8) {
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
            assert!(wire_of(*left) < wire_of(*right));
        }
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

fn assert_parameterized_closed_set_order<T: Clone + Ord + std::fmt::Debug>(ordered: &[T]) {
    for pair in ordered.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
        }
    }
    let collected: Vec<T> = ordered
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), ordered);
}

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: derived Ord across every unit-variant closed set, parameterized closed set, and ordered record struct in declaration strictly matches ALL/wire_code order, variant declaration order, and declared field order.
/// Arrange: ALL slices of all nine unit-variant closed sets plus variant-ordered and single-field-differing sequences across parameterized closed sets and ordered key, fencing, outcome, plan, and declaration structs.
/// Act: compare adjacent items under Ord and insert reversed sequences into BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord (and wire_code where wire-coded), every parameterized closed set and ordered struct orders by declared variant and field, and BTreeSet reproduces canonical order.
#[test]
fn closed_set_types_maintain_canonical_total_order_and_btree_reproducibility() {
    // Arrange
    let secret_32 = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_64 = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 64,
    };
    let fingerprint_forms = [
        InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        },
        InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 128,
        },
        InputFingerprintSlotForm::SecretWrapperDigest {
            secret_form: secret_32,
        },
        InputFingerprintSlotForm::SecretWrapperDigest {
            secret_form: secret_64,
        },
        InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: secret_32,
            },
        },
    ];
    let custody_forms = [
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
            secret_form: secret_32,
        }),
        SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        SingleUseCustodySlotForm::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::PqPureMlDsa87),
    ];
    let dedup_forms = [
        ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        ServiceDeduplicationForm::ClaimVoucherIdentifier,
        ServiceDeduplicationForm::KeyRotationCounter {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            signer_scheme: SignatureSchemeId::MlDsa87,
        },
        ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            minimum_tier: SettlementTierIdentifier::Soft,
        },
        ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            minimum_tier: SettlementTierIdentifier::Hard,
        },
        ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        ServiceDeduplicationForm::HostScopedLabel,
    ];
    let arm_forms = [
        IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![build_outcome_output_slot_declaration(
                OutcomeOutputSlotDeclarationOverrides {
                    slot_index: Some(0),
                    custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                    single_use_custody_form: None,
                },
            )],
        },
        IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: None,
        },
        IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    ];
    let input_forms: Vec<IdempotencyStoreInputForm> = IdempotencyStoreOperationKind::ALL
        .into_iter()
        .map(|op| {
            build_idempotency_store_input_form(IdempotencyStoreInputFormOverrides {
                operation_kind: Some(op),
                ..Default::default()
            })
        })
        .collect();
    let renew_stage = IdempotencyStoreInputForm::RenewStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let renew_inner = IdempotencyStoreInputForm::RenewStageLease {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
    };
    let output_forms: Vec<IdempotencyStoreOutputForm> = IdempotencyStoreOperationKind::ALL
        .into_iter()
        .map(|op| {
            build_idempotency_store_output_form(IdempotencyStoreOutputFormOverrides {
                operation_kind: Some(op),
                ..Default::default()
            })
        })
        .collect();
    let ns_alpha = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("alpha.stage".to_owned()),
    });
    let ns_beta = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("beta.stage".to_owned()),
    });
    let out_alpha = IdempotencyStoreOutputForm::StageOutcomeSettled {
        namespace: ns_alpha,
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: build_idempotency_outcome_record_form(Default::default()),
    };
    let out_beta = IdempotencyStoreOutputForm::StageOutcomeSettled {
        namespace: ns_beta,
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: build_idempotency_outcome_record_form(Default::default()),
    };

    // Act
    let renew_cmp = renew_stage.cmp(&renew_inner);
    let out_cmp = out_alpha.cmp(&out_beta);
    let valid_slot_kinds = [
        ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
        ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest),
        ValidOutcomeOutputSlotKind::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        ValidOutcomeOutputSlotKind::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        ValidOutcomeOutputSlotKind::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        ValidOutcomeOutputSlotKind::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        ValidOutcomeOutputSlotKind::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
    ];
    let valid_saga_states = [
        ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
        ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::PendingOperatorAlert,
        },
        ValidSagaLifecycleAndEscalation::CompensatingReverse {
            escalation_state: SagaEscalationState::Clear,
        },
        ValidSagaLifecycleAndEscalation::Finalizing {
            escalation_state: SagaEscalationState::Clear,
        },
        ValidSagaLifecycleAndEscalation::Completed {
            escalation_state: SagaEscalationState::Clear,
        },
        ValidSagaLifecycleAndEscalation::CompensatedAborted {
            escalation_state: SagaEscalationState::Clear,
        },
        ValidSagaLifecycleAndEscalation::EscalatedUnresolvable {
            alert_state: SagaOperatorAlertState::PendingOperatorAlert,
        },
        ValidSagaLifecycleAndEscalation::EscalatedUnresolvable {
            alert_state: SagaOperatorAlertState::AlertDispatched,
        },
    ];
    let ns_first = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("a01.stage".to_owned()),
    });
    let ns_second = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("b02.stage".to_owned()),
    });
    let classified_keys = [
        ClassifiedNamespacedKey::Stage(build_namespaced_stage_key(NamespacedStageKeyOverrides {
            namespace: Some(ns_first.clone()),
            ..Default::default()
        })),
        ClassifiedNamespacedKey::Stage(build_namespaced_stage_key(NamespacedStageKeyOverrides {
            namespace: Some(ns_second.clone()),
            ..Default::default()
        })),
        ClassifiedNamespacedKey::SagaRun(build_namespaced_saga_run_key(
            NamespacedSagaRunKeyOverrides {
                namespace: Some(ns_first.clone()),
                ..Default::default()
            },
        )),
    ];
    let rec_first = build_namespaced_record_key(NamespacedRecordKeyOverrides {
        namespace: Some(ns_first.clone()),
        ..Default::default()
    });
    let rec_second = build_namespaced_record_key(NamespacedRecordKeyOverrides {
        namespace: Some(ns_second.clone()),
        ..Default::default()
    });
    let fencing_checks = [
        NamespacedFencingCheck::from_record_key(build_fencing_check_from_record_key_params(
            FencingCheckFromRecordKeyParamsOverrides {
                record_key: Some(rec_first.clone()),
                ..Default::default()
            },
        )),
        NamespacedFencingCheck::from_record_key(build_fencing_check_from_record_key_params(
            FencingCheckFromRecordKeyParamsOverrides {
                record_key: Some(rec_second.clone()),
                ..Default::default()
            },
        )),
    ];
    let non_current_first = build_non_current_fencing_witness(NonCurrentFencingWitnessOverrides {
        record_key: Some(rec_first.clone()),
        ..Default::default()
    });
    let non_current_second = build_non_current_fencing_witness(NonCurrentFencingWitnessOverrides {
        record_key: Some(rec_second.clone()),
        ..Default::default()
    });
    let classified_fencing = [
        ClassifiedFencingCheck::AuthoritativeCurrent {
            record_key: rec_first.clone(),
            active_grant: non_current_first.current_grant(),
        },
        ClassifiedFencingCheck::AuthoritativeCurrent {
            record_key: rec_second.clone(),
            active_grant: non_current_first.current_grant(),
        },
        ClassifiedFencingCheck::RejectedNonCurrent(non_current_first.clone()),
        ClassifiedFencingCheck::RejectedNonCurrent(non_current_second.clone()),
    ];
    let ordered_slot_decls = [
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(0),
            ..Default::default()
        }),
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(1),
            ..Default::default()
        }),
    ];
    let ordered_outcome_forms = [
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(arm_forms[0].clone()),
            ..Default::default()
        }),
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(arm_forms[1].clone()),
            ..Default::default()
        }),
    ];
    let ordered_plans = [
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            namespace: Some(ns_first.clone()),
            ..Default::default()
        }),
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            namespace: Some(ns_second.clone()),
            ..Default::default()
        }),
    ];
    let ordered_decls = [
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
            max_fingerprint_slots: Some(4),
            ..Default::default()
        }),
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
            max_fingerprint_slots: Some(8),
            ..Default::default()
        }),
    ];

    // Assert
    assert_all_slice_strict_order(
        &IdempotencyStoreDomain::ALL,
        IdempotencyStoreDomain::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyStoreIdentifier::ALL,
        IdempotencyStoreIdentifier::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyRecordTableKind::ALL,
        IdempotencyRecordTableKind::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyStoreOperationKind::ALL,
        IdempotencyStoreOperationKind::wire_code,
    );
    assert_all_slice_strict_order(
        &SagaStageProgressState::ALL,
        SagaStageProgressState::wire_code,
    );
    assert_all_slice_strict_order(
        &SagaRunLifecycleState::ALL,
        SagaRunLifecycleState::wire_code,
    );
    assert_all_slice_strict_order(&SagaEscalationState::ALL, SagaEscalationState::wire_code);
    assert_parameterized_closed_set_order(&MultiUseOutputCustodyMode::ALL);
    assert_parameterized_closed_set_order(&SagaOperatorAlertState::ALL);
    assert_parameterized_closed_set_order(&valid_slot_kinds);
    assert_parameterized_closed_set_order(&valid_saga_states);
    assert_parameterized_closed_set_order(&fingerprint_forms);
    assert_parameterized_closed_set_order(&custody_forms);
    assert_parameterized_closed_set_order(&dedup_forms);
    assert_parameterized_closed_set_order(&arm_forms);
    assert_parameterized_closed_set_order(&input_forms);
    assert_eq!(renew_cmp, std::cmp::Ordering::Less);
    assert_parameterized_closed_set_order(&output_forms);
    assert_eq!(out_cmp, std::cmp::Ordering::Less);
    assert_parameterized_closed_set_order(&classified_keys);
    assert_parameterized_closed_set_order(&classified_fencing);
    assert_parameterized_closed_set_order(&[rec_first, rec_second]);
    assert_parameterized_closed_set_order(&[
        build_namespaced_stage_key(NamespacedStageKeyOverrides {
            namespace: Some(ns_first.clone()),
            ..Default::default()
        }),
        build_namespaced_stage_key(NamespacedStageKeyOverrides {
            namespace: Some(ns_second.clone()),
            ..Default::default()
        }),
    ]);
    assert_parameterized_closed_set_order(&[
        build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns_first),
            ..Default::default()
        }),
        build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns_second),
            ..Default::default()
        }),
    ]);
    assert_parameterized_closed_set_order(&fencing_checks);
    assert_parameterized_closed_set_order(&[non_current_first, non_current_second]);
    assert_parameterized_closed_set_order(&ordered_slot_decls);
    assert_parameterized_closed_set_order(&ordered_outcome_forms);
    assert_parameterized_closed_set_order(&ordered_plans);
    assert_parameterized_closed_set_order(&ordered_decls);
} // closed_set_types_maintain_canonical_total_order_and_btree_reproducibility
