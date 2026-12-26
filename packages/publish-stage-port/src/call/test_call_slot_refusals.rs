//! Unit tests for `call_publish_stage` `Fresh` operation-mismatch and non-decoding slot-alignment refusals on `DerivePublisherKeys` in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    build_compatibility_statement_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProductOverrides, PieceGeometryForm,
    PieceGeometryProductOverrides, build_group_index_product, build_piece_geometry_product,
};

use crate::declaration::{
    PublishStageIdentifier, PublishStageInputSlotRole, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_stage_plan_params,
};
use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    DerivePublisherKeysInputOverrides, PublishInvocationEnvelope, PublishStageInput,
    PublishStagePayloadOverrides, build_derive_publisher_keys_input, build_publish_stage_payload,
};

use super::test_harness::{PanicOnInvokePort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_member_binding, call_publish_stage,
};

/// Covers: PC-01@v3, PC-02@v3, CR-05@v3, FF-09@v3, R10@v3, BRANCH-CALL-FRESH-OPERATION-MISMATCH@v3
/// Contract: call_publish_stage refuses a Fresh payload whose operation disagrees with plan_params.operation() with ReceiptFormRefusal(DeploymentAllocation) without invoking the port and moves all single-use inputs intact.
/// Arrange: PanicOnInvokePort deps, PublishDeployment call params, and a Fresh DerivePublisherKeys payload.
/// Act: invoke call_publish_stage and poll to completion.
/// Assert: returns whole expected ValueRefusal error and identical single-use inputs by constant-time equality.
#[test]
fn call_publish_stage_refuses_fresh_operation_mismatch_and_recovers_single_use_inputs() {
    // Arrange
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(PanicOnInvokePort),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
    let mismatched_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
                DerivePublisherKeysInputOverrides::default(),
            ))),
        )),
        ..Default::default()
    });
    let expected_inputs = PublishStageInput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default()),
    ))
    .into_unconsumed_single_use_inputs();
    let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::ValueRefusal,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::ReceiptValidation,
        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
        },
        unconsumed_single_use_inputs: expected_inputs,
    });

    // Act
    let err = poll_ready(call_publish_stage(&deps, params, mismatched_payload))
        .expect_err("operation mismatch must refuse ahead of dispatch");

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.into_unconsumed_single_use_inputs(),
        expected_err.into_unconsumed_single_use_inputs()
    );
} // call_publish_stage_refuses_fresh_operation_mismatch_and_recovers_single_use_inputs

/// Covers: CR-05@v3, PC-01@v3, BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v3
/// Contract: call_publish_stage refuses mismatched DerivePublisherKeysInput slots (seed, plaintext_root, compatibility_statement, target_group_indices) ahead of port dispatch and returns single-use wrappers unchanged.
/// Arrange: PanicOnInvokePort deps and four DerivePublisherKeys Fresh payloads each corrupting one slot descriptor.
/// Act: invoke call_publish_stage for each mismatched payload.
/// Assert: each case matches its whole expected PublishStageError and recovers all single-use inputs unchanged by constant-time equality.
#[test]
fn call_publish_stage_refuses_mismatched_derive_keys_slots_without_invoking_port() {
    // Arrange
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(PanicOnInvokePort),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
        plan_params: Some(build_publish_stage_plan_params(
            PublishStagePlanParamsOverrides {
                operation: Some(PublishStageOperationKind::DerivePublisherKeys),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let evm_geom = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let cases = [
        (
            "wrong_publisher_seed",
            "BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v3",
            build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
                publisher_derivation_seed: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(vec![0x77_u8; 32]),
                    },
                )),
                piece_geometry: Some(build_piece_geometry_product(
                    PieceGeometryProductOverrides {
                        form: Some(evm_geom),
                        view: None,
                    },
                )),
                target_group_indices: Some(vec![build_group_index_product(
                    GroupIndexProductOverrides {
                        form: Some(GroupIndexForm::EvmAbi),
                        view: None,
                    },
                )]),
                ..Default::default()
            }),
            PublishStageInputSlotRole::PublisherDerivationSecret,
            PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
        ),
        (
            "wrong_plaintext_root",
            "BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v3",
            build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
                plaintext_root: Some(build_merkle_root_product(
                    MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::PlaintextKeyed {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        }),
                        view: None,
                    },
                )),
                piece_geometry: Some(build_piece_geometry_product(
                    PieceGeometryProductOverrides {
                        form: Some(evm_geom),
                        view: None,
                    },
                )),
                target_group_indices: Some(vec![build_group_index_product(
                    GroupIndexProductOverrides {
                        form: Some(GroupIndexForm::EvmAbi),
                        view: None,
                    },
                )]),
                ..Default::default()
            }),
            PublishStageInputSlotRole::MerkleCommitments,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        ),
        (
            "wrong_compatibility_statement",
            "BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v3",
            build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
                compatibility_statement: Some(build_compatibility_statement_product(
                    CompatibilityStatementConstructorParamsOverrides {
                        form_descriptor: Some(
                            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                        ),
                        view: None,
                    },
                )),
                piece_geometry: Some(build_piece_geometry_product(
                    PieceGeometryProductOverrides {
                        form: Some(evm_geom),
                        view: None,
                    },
                )),
                target_group_indices: Some(vec![build_group_index_product(
                    GroupIndexProductOverrides {
                        form: Some(GroupIndexForm::EvmAbi),
                        view: None,
                    },
                )]),
                ..Default::default()
            }),
            PublishStageInputSlotRole::CompatibilityStatement,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        ),
        (
            "wrong_target_group_index",
            "BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v3",
            build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
                piece_geometry: Some(build_piece_geometry_product(
                    PieceGeometryProductOverrides {
                        form: Some(evm_geom),
                        view: None,
                    },
                )),
                target_group_indices: Some(vec![build_group_index_product(
                    GroupIndexProductOverrides {
                        form: Some(GroupIndexForm::FieldFrame),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
            PublishStageInputSlotRole::PieceGeometry,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        ),
    ];

    // Act
    let results: Vec<(&str, &str, PublishStageError, PublishStageError)> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, input, expected_slot, expected_action)| {
                let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
                    envelope: Some(PublishInvocationEnvelope::Fresh(
                        PublishStageInput::DerivePublisherKeys(Box::new(input)),
                    )),
                    ..Default::default()
                });
                let expected_inputs = PublishStageInput::DerivePublisherKeys(Box::new(
                    build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default()),
                ))
                .into_unconsumed_single_use_inputs();
                let expected_err =
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::DerivePublisherKeys,
                        failed_capability: PublishStageFailedCapability::ReceiptValidation,
                        recovery_action: expected_action,
                        detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                            expected_slot,
                        },
                        unconsumed_single_use_inputs: expected_inputs,
                    });
                let actual_err = poll_ready(call_publish_stage(&deps, params, payload))
                    .expect_err("mismatched DerivePublisherKeys slot must refuse");
                (case_name, branch_tag, actual_err, expected_err)
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual_err, expected_err) in results {
        assert_eq!(
            actual_err, expected_err,
            "case {case_name} ({branch_tag}): outer PublishStageError mismatch"
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_err.into_unconsumed_single_use_inputs(),
            "case {case_name} ({branch_tag}): recovered single-use inputs must match by constant-time equality"
        );
    }
} // call_publish_stage_refuses_mismatched_derive_keys_slots_without_invoking_port
