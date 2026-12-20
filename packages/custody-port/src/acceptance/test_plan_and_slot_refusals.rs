//! Unit tests covering crash-repetition, idempotency-scope, input-slot-relations, and unexpected-slot refusals for [`super::accept_custody`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyDeclarationError, CustodyIdentifier,
    CustodyInputFormDescriptor, CustodyInputSlot, CustodyMemberDeclarationOverrides,
    CustodyOperationKind, CustodyRecordKind, CustodyRecoveryMode, CustodyStagePlanParamsOverrides,
    DeviceRole, build_custody_member_declaration, build_custody_stage_plan_params,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, CustodyCompositionRefusal, accept_custody,
    build_custody_acceptance_deps, build_custody_acceptance_params,
    build_custody_acceptance_payload,
};

/// Covers: IC-05, BRANCH-REFUSE-READ-ONLY-CRASH-REPETITION
/// Contract: accept_custody returns ReadOnlyForbidsCrashRepetitionAdmission when ReadCustodiedMaterial sets admits_crash_repetition to true.
/// Arrange: ReadCustodiedMaterial plan with admits_crash_repetition = true and matching ReadCustodiedMaterial input form.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission { operation: ReadCustodiedMaterial }).
#[test]
fn refuses_crash_repetition_admission_on_read_only_operation() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                admits_crash_repetition: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::HolderSeed,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission {
                operation: CustodyOperationKind::ReadCustodiedMaterial,
            }
        )
    );
} // refuses_crash_repetition_admission_on_read_only_operation

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNADMITTED-CRASH-REPETITION
/// Contract: accept_custody returns UnadmittedCrashRepetition on an irreversible stage when declaration requires explicit repetition admission and plan_params sets admits_crash_repetition to false.
/// Arrange: MayRepeatRequiresPlanAdmission declaration paired with ProvisionRootAuthority plan where admits_crash_repetition = false.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnadmittedCrashRepetition { identifier: Keyring, operation: ProvisionRootAuthority, behavior: MayRepeatRequiresPlanAdmission }).
#[test]
fn refuses_unadmitted_crash_repetition_on_irreversible_operation() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        crash_repetition_behavior: Some(
            CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
        ),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnadmittedCrashRepetition {
            identifier: CustodyIdentifier::Keyring,
            operation: CustodyOperationKind::ProvisionRootAuthority,
            behavior: CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
        })
    );
} // refuses_unadmitted_crash_repetition_on_irreversible_operation

/// Covers: IC-05, CR-07, BRANCH-REFUSE-IDEMPOTENCY-SCOPE-MISMATCH
/// Contract: accept_custody returns IdempotencyScopeMismatch when observed_key_scope disagrees with plan_params's widened execution_scope, including SagaRun on irreversible stages and any scope on ReadCustodiedMaterial.
/// Arrange: (1) ProvisionRootAuthority expecting StageExecution with observed SagaRun, (2) ProvisionRootAuthority with observed InnerFamilyCall, and (3) ReadCustodiedMaterial expecting None with observed StageExecution.
/// Act: call accept_custody on all three mismatched key scopes.
/// Assert: each returns Err(CustodyCompositionRefusal::IdempotencyScopeMismatch) with exact expected_scope and actual_scope.
#[test]
fn refuses_idempotency_scope_mismatch_across_irreversible_and_read_only_stages() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let write_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let saga_run_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        observed_key_scope: Some(Some(IdempotencyScopeKind::SagaRun)),
        ..Default::default()
    });
    let inner_call_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        observed_key_scope: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
        ..Default::default()
    });
    let read_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let read_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::HolderSeed,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        observed_key_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
        ..Default::default()
    });

    // Act
    let saga_result = accept_custody(&deps, write_params.clone(), saga_run_payload);
    let inner_result = accept_custody(&deps, write_params, inner_call_payload);
    let read_result = accept_custody(&deps, read_params, read_payload);

    // Assert
    assert_eq!(
        saga_result,
        Err(CustodyCompositionRefusal::IdempotencyScopeMismatch {
            expected_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
            actual_scope: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        inner_result,
        Err(CustodyCompositionRefusal::IdempotencyScopeMismatch {
            expected_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
            actual_scope: IdempotencyScopeKind::InnerFamilyCall,
        })
    );
    assert_eq!(
        read_result,
        Err(CustodyCompositionRefusal::IdempotencyScopeMismatch {
            expected_scope: None,
            actual_scope: IdempotencyScopeKind::StageExecution,
        })
    );
} // refuses_idempotency_scope_mismatch_across_irreversible_and_read_only_stages

/// Covers: IC-05, IW-02, IW-04, IW-05, BRANCH-REFUSE-INPUT-SLOT-RELATIONS
/// Contract: accept_custody propagates CustodyInputFormDescriptor::validate_slot_relations errors intact inside CustodyCompositionRefusal::Declaration.
/// Arrange: four invalid input forms: (1) ProvisionRootAuthority with Ed25519 under PostQuantumOrHybridHandshake, (2) ExplicitRotation recovery with InitialMlDsa87Anchor, (3) PersistEntitlementEnvelope with MlKem1024PairwiseSecretSync, and (4) Reader ReadCustodiedMaterial targeting HolderSeed.
/// Act: call accept_custody on all four forms and inspect Error::source on the first refusal.
/// Assert: each returns Err(CustodyCompositionRefusal::Declaration(expected)) and Error::source downcasts to &CustodyDeclarationError.
#[test]
fn propagates_input_slot_relations_declaration_refusals_intact() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let bad_handshake_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::Ed25519,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }),
            ..Default::default()
        });

    let recover_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bad_rotation_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                recovery_mode: CustodyRecoveryMode::ExplicitRotation,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }),
            ..Default::default()
        });

    let persist_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let pairwise_sync_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::PersistEntitlementEnvelope {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            }),
            ..Default::default()
        });

    let reader_read_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let reader_root_record_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                record_kind: CustodyRecordKind::HolderSeed,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            }),
            ..Default::default()
        });

    // Act
    let handshake_res = accept_custody(&deps, root_params, bad_handshake_payload);
    let rotation_res = accept_custody(&deps, recover_params, bad_rotation_payload);
    let sync_res = accept_custody(&deps, persist_params, pairwise_sync_payload);
    let reader_res = accept_custody(&deps, reader_read_params, reader_root_record_payload);

    // Assert
    let expected_handshake = CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
        handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        scheme_id: SignatureSchemeId::Ed25519,
    };
    assert_eq!(
        handshake_res,
        Err(CustodyCompositionRefusal::Declaration(
            expected_handshake.clone()
        ))
    );
    if let Err(ref refusal) = handshake_res {
        assert_eq!(
            refusal
                .source()
                .and_then(|err| err.downcast_ref::<CustodyDeclarationError>()),
            Some(&expected_handshake)
        );
    }
    assert_eq!(
        rotation_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
                actual_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        ))
    );
    assert_eq!(
        sync_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            }
        ))
    );
    assert_eq!(
        reader_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
                record_kind: CustodyRecordKind::HolderSeed,
            }
        ))
    );
} // propagates_input_slot_relations_declaration_refusals_intact

/// Covers: IC-05, CR-07, BRANCH-REFUSE-UNEXPECTED-SLOT-DESCRIPTOR
/// Contract: accept_custody returns UnexpectedSlotDescriptor when secret_slot_forms, single_use_issuance_form, or envelope_secret_key_forms are supplied to operations excluding those input slots.
/// Arrange: (1) ReadCustodiedMaterial with secret_slot_forms carrying HolderSeed, (2) ProvisionRootAuthority with single_use_issuance_form, and (3) PersistEntitlementEnvelope with envelope_secret_key_forms.
/// Act: call accept_custody on all three payloads.
/// Assert: each returns Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor) with its operation and disallowed CustodyInputSlot.
#[test]
fn refuses_unexpected_slot_descriptors_on_disallowed_operations() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let read_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let extra_secret_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                record_kind: CustodyRecordKind::HolderSeed,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            }),
            secret_slot_forms: Some(BTreeSet::from([SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            }])),
            ..Default::default()
        });

    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let extra_single_use_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            single_use_issuance_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 1_024,
                },
            })),
            ..Default::default()
        });

    let persist_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let extra_env_key_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::PersistEntitlementEnvelope {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            }),
            envelope_secret_key_forms: Some(BTreeSet::from([
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            ])),
            ..Default::default()
        });

    // Act
    let secret_res = accept_custody(&deps, read_params, extra_secret_payload);
    let single_use_res = accept_custody(&deps, root_params, extra_single_use_payload);
    let env_key_res = accept_custody(&deps, persist_params, extra_env_key_payload);

    // Assert
    assert_eq!(
        secret_res,
        Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation: CustodyOperationKind::ReadCustodiedMaterial,
            slot: CustodyInputSlot::HolderSeedMaterial,
        })
    );
    assert_eq!(
        single_use_res,
        Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation: CustodyOperationKind::ProvisionRootAuthority,
            slot: CustodyInputSlot::ErasedRzIssuanceSecret,
        })
    );
    assert_eq!(
        env_key_res,
        Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation: CustodyOperationKind::PersistEntitlementEnvelope,
            slot: CustodyInputSlot::RecipientEnvelopeSecret,
        })
    );
} // refuses_unexpected_slot_descriptors_on_disallowed_operations
