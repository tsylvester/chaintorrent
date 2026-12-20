//! Unit tests proving input/output form descriptors and `CustodyStagePlanParams` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyInputFormDescriptor, CustodyKdfProfile,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyRecordKind, CustodyRecoveryMode,
    CustodyStagePlanParams, CustodyUserPresenceMode, DeviceRole, IssuanceCustodyOrigin,
    RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation,
    SharedCompensableOperation, SharedResumableOperation, WrappingKeyProtectionKind,
};
use super::mock::{UpgradeVerificationFormOverrides, build_upgrade_verification_form_descriptor};
use super::mock_plan_and_conformance::{
    CustodyStagePlanParamsConstructorParamsOverrides,
    CustodyStagePlanParamsInfallibleParamsOverrides,
    build_custody_stage_plan_params_constructor_params,
    build_custody_stage_plan_params_infallible_params,
};

/// Covers: IW-02, IW-04, IW-05, BRANCH-CLOSED-SET-ORDER, BRANCH-INPUT-FORM-PROJECTIONS, BRANCH-INPUT-FORM-VALIDATE-HANDSHAKE-SCHEME-REFUSED, BRANCH-INPUT-FORM-VALIDATE-EXPLICIT-ROTATION-GUARD, BRANCH-INPUT-FORM-VALIDATE-PAIRWISE-SYNC-ENVELOPE-REFUSED, BRANCH-INPUT-FORM-VALIDATE-READ-ROLE-RECORD-CONFINEMENT, BRANCH-INPUT-FORM-VALIDATE-VALID, BRANCH-OUTPUT-FORM-INHERITANCE-PROJECTIONS
/// Contract: CustodyInputFormDescriptor and CustodyOutputFormDescriptor order deterministically across all nine variants, single-field differences, and BTreeSet insertion, project operation_kind, required_device_role, emitted_blob_version, and output inheritance rules, and validate slot relations across all nine variants.
/// Arrange: valid and invalid CustodyInputFormDescriptor variants alongside all nine CustodyOutputFormDescriptor variants.
/// Act: invoke operation_kind, required_device_role, validate_slot_relations, emitted_blob_version, and inherited_properties.
/// Assert: invalid slot relations return exact CustodyDeclarationError arms while valid input and output forms match canonical operation kinds and inheritance slices.
#[test]
fn input_and_output_form_descriptors_enforce_slot_relations_and_inheritance() {
    // Arrange
    let valid_inputs = [
        CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
        },
        CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        },
        CustodyInputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
            interval_index_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        },
        CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides::default()),
        ),
        CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Root,
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
    ];
    let bad_handshake = CustodyInputFormDescriptor::ProvisionRootAuthority {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        signing_scheme: SignatureSchemeId::Secp256k1,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let bad_rotation_scheme = CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        recovery_mode: CustodyRecoveryMode::ExplicitRotation,
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        signing_scheme: SignatureSchemeId::Ed25519,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
    };
    let bad_rotation_anchor = CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        recovery_mode: CustodyRecoveryMode::ExplicitRotation,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        signing_scheme: SignatureSchemeId::MlDsa87,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let bad_pairwise_envelope = CustodyInputFormDescriptor::PersistEntitlementEnvelope {
        device_role: DeviceRole::Root,
        blob_version: CustodyBlobVersion::V1,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
        interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
        envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
    };
    let bad_reader_read = CustodyInputFormDescriptor::ReadCustodiedMaterial {
        device_role: DeviceRole::Reader,
        blob_version: CustodyBlobVersion::V1,
        record_kind: CustodyRecordKind::HolderSeed,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let outputs = [
        CustodyOutputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
        },
        CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        },
        CustodyOutputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
            interval_index_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            credential_form: CredentialForm::C12MpCat5Asset,
        },
        CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
            device_role: DeviceRole::Root,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            verified_suites: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
        },
        CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Root,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        CustodyOutputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Reader,
            record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
    ];

    // Act & Assert
    let expected_roles = [
        DeviceRole::Root,
        DeviceRole::Reader,
        DeviceRole::Root,
        DeviceRole::Reader,
        DeviceRole::Root,
        DeviceRole::Root,
        DeviceRole::Root,
        DeviceRole::Reader,
        DeviceRole::Reader,
    ];
    for (idx, input) in valid_inputs.iter().enumerate() {
        let expected_op = CustodyOperationKind::ALL[idx];
        assert_eq!(input.operation_kind(), expected_op);
        assert_eq!(input.required_device_role(), expected_roles[idx]);
        assert_eq!(input.validate_slot_relations(), Ok(expected_op));
    }
    assert_eq!(
        bad_handshake.validate_slot_relations(),
        Err(
            CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Secp256k1,
            }
        )
    );
    assert_eq!(
        bad_rotation_scheme.validate_slot_relations(),
        Err(CustodyDeclarationError::NonMlDsa87ExplicitRotationScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        bad_rotation_anchor.validate_slot_relations(),
        Err(
            CustodyDeclarationError::ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
                actual_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        )
    );
    assert_eq!(
        bad_pairwise_envelope.validate_slot_relations(),
        Err(
            CustodyDeclarationError::PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            }
        )
    );
    assert_eq!(
        bad_reader_read.validate_slot_relations(),
        Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
            record_kind: CustodyRecordKind::HolderSeed,
        })
    );
    for (output, expected_op) in outputs.iter().zip(CustodyOperationKind::ALL) {
        assert_eq!(output.operation_kind(), expected_op);
        assert_eq!(
            output.inherited_properties(),
            expected_op.output_inheritance_rules()
        );
        let expects_version = !matches!(
            expected_op,
            CustodyOperationKind::PurgeRevokedDeviceCustody
                | CustodyOperationKind::ReadCustodiedMaterial
        );
        assert_eq!(output.emitted_blob_version().is_some(), expects_version);
    }
    for pair in valid_inputs.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let ordered_inputs: Vec<CustodyInputFormDescriptor> =
        BTreeSet::from_iter(valid_inputs.iter().rev().cloned())
            .into_iter()
            .collect();
    assert_eq!(ordered_inputs.as_slice(), &valid_inputs);
    assert!(
        CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        } < CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }
    );
    for pair in outputs.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let ordered_outputs: Vec<CustodyOutputFormDescriptor> =
        BTreeSet::from_iter(outputs.iter().rev().cloned())
            .into_iter()
            .collect();
    assert_eq!(ordered_outputs.as_slice(), &outputs);
    assert!(
        CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Root,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        } < CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }
    );
} // input_and_output_form_descriptors_enforce_slot_relations_and_inheritance

/// Covers: IW-02, IW-05, BRANCH-STAGE-PLAN-PARAMS-NEW-INFALLIBLE, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-ROOT-OPERATION-ON-READER, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-READ-ONLY-SCOPE-OR-WIRING-REFUSED, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-IRREVERSIBLE-MISSING-SCOPE, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-COMPENSABLE-MISSING-WIRING, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-RESUMABLE-FORBIDS-COMPENSATION-WIRING, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-VALID
/// Contract: CustodyStagePlanParams::new constructs valid read-only, compensable, and resumable plans infallibly while try_new enforces role confinement, execution_scope presence, and finalizer/compensation wiring.
/// Arrange: infallible params across all four RoleAndFinalityScopedOperationPlan arms plus invalid boundary constructor params for each refusal class.
/// Act: invoke CustodyStagePlanParams::new and CustodyStagePlanParams::try_new.
/// Assert: infallible plans expose exact fields and every invalid boundary input returns its exact CustodyDeclarationError.
#[test]
fn custody_stage_plan_params_enforce_role_and_finality_wiring() {
    // Arrange
    let root_comp_plan =
        CustodyStagePlanParams::new(build_custody_stage_plan_params_infallible_params(
            CustodyStagePlanParamsInfallibleParamsOverrides {
                operation_plan: Some(RoleAndFinalityScopedOperationPlan::RootCompensable {
                    operation: RootOnlyCompensableOperation::StoreErasedRzIssuanceSecret,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                }),
                admits_crash_repetition: Some(true),
                ..Default::default()
            },
        ));
    let read_plan = CustodyStagePlanParams::new(build_custody_stage_plan_params_infallible_params(
        CustodyStagePlanParamsInfallibleParamsOverrides {
            operation_plan: Some(RoleAndFinalityScopedOperationPlan::ReadOnly {
                device_role: DeviceRole::Reader,
            }),
            ..Default::default()
        },
    ));
    let shared_comp_plan =
        CustodyStagePlanParams::new(build_custody_stage_plan_params_infallible_params(
            CustodyStagePlanParamsInfallibleParamsOverrides {
                operation_plan: Some(RoleAndFinalityScopedOperationPlan::SharedCompensable {
                    device_role: DeviceRole::Reader,
                    operation: SharedCompensableOperation::PersistEntitlementEnvelope,
                    execution_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
                }),
                ..Default::default()
            },
        ));
    let resumable_plan =
        CustodyStagePlanParams::new(build_custody_stage_plan_params_infallible_params(
            CustodyStagePlanParamsInfallibleParamsOverrides {
                operation_plan: Some(RoleAndFinalityScopedOperationPlan::SharedResumable {
                    device_role: DeviceRole::Root,
                    operation: SharedResumableOperation::FinalizeVerifiedUpgrade,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                }),
                ..Default::default()
            },
        ));

    // Act
    let valid_boundary =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides::default(),
        ));
    let reader_root_op =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
                ..Default::default()
            },
        ));
    let read_with_scope =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                execution_scope: Some(Some(ExecutionIdempotencyScopeKind::StageExecution)),
                ..Default::default()
            },
        ));
    let read_with_wiring =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                has_wired_finalizer: Some(true),
                ..Default::default()
            },
        ));
    let missing_scope =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                execution_scope: Some(None),
                ..Default::default()
            },
        ));
    let missing_comp =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
                has_wired_compensation: Some(false),
                ..Default::default()
            },
        ));
    let resumable_with_wiring =
        CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
            CustodyStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                has_wired_finalizer: Some(true),
                ..Default::default()
            },
        ));

    // Assert
    assert!(valid_boundary.is_ok());
    assert_eq!(root_comp_plan.device_role(), DeviceRole::Root);
    assert_eq!(
        root_comp_plan.operation_kind(),
        CustodyOperationKind::StoreErasedRzIssuanceSecret
    );
    assert_eq!(
        root_comp_plan.expected_blob_version(),
        CustodyBlobVersion::V1
    );
    assert_eq!(
        root_comp_plan.wrapping_key_protection(),
        WrappingKeyProtectionKind::OsNativeKeystore
    );
    assert_eq!(
        root_comp_plan.kdf_profile(),
        CustodyKdfProfile::Kmac256Sp800_185
    );
    assert_eq!(
        root_comp_plan.user_presence_mode(),
        CustodyUserPresenceMode::InteractiveDaemonConfirmation
    );
    assert_eq!(
        root_comp_plan.execution_scope(),
        Some(ExecutionIdempotencyScopeKind::StageExecution)
    );
    assert!(root_comp_plan.has_wired_finalizer() && root_comp_plan.has_wired_compensation());
    assert!(root_comp_plan.admits_crash_repetition());
    assert_eq!(read_plan.device_role(), DeviceRole::Reader);
    assert_eq!(
        read_plan.operation_kind(),
        CustodyOperationKind::ReadCustodiedMaterial
    );
    assert_eq!(read_plan.execution_scope(), None);
    assert!(!read_plan.has_wired_finalizer() && !read_plan.has_wired_compensation());
    assert!(!read_plan.admits_crash_repetition());
    assert!(shared_comp_plan.has_wired_finalizer() && shared_comp_plan.has_wired_compensation());
    assert!(!resumable_plan.has_wired_finalizer() && !resumable_plan.has_wired_compensation());
    assert_eq!(
        reader_root_op,
        Err(CustodyDeclarationError::RootOnlyOperationRefusedOnReader {
            operation: CustodyOperationKind::ProvisionRootAuthority,
        })
    );
    assert_eq!(
        read_with_scope,
        Err(CustodyDeclarationError::ReadOnlyOperationForbidsExecutionIdempotencyScope)
    );
    assert_eq!(
        read_with_wiring,
        Err(
            CustodyDeclarationError::NonCompensableOperationForbidsFinalizerOrCompensation {
                operation: CustodyOperationKind::ReadCustodiedMaterial,
                has_wired_finalizer: true,
                has_wired_compensation: false,
            }
        )
    );
    assert_eq!(
        missing_scope,
        Err(
            CustodyDeclarationError::IrreversibleOperationRequiresExecutionIdempotencyScope {
                operation: CustodyOperationKind::PersistEntitlementEnvelope,
            }
        )
    );
    assert_eq!(
        missing_comp,
        Err(
            CustodyDeclarationError::CompensableOperationRequiresFinalizerAndCompensation {
                operation: CustodyOperationKind::ProvisionRootAuthority,
                has_wired_finalizer: true,
                has_wired_compensation: false,
            }
        )
    );
    assert_eq!(
        resumable_with_wiring,
        Err(
            CustodyDeclarationError::NonCompensableOperationForbidsFinalizerOrCompensation {
                operation: CustodyOperationKind::FinalizeVerifiedUpgrade,
                has_wired_finalizer: true,
                has_wired_compensation: false,
            }
        )
    );
} // custody_stage_plan_params_enforce_role_and_finality_wiring
