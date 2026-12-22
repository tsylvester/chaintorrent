//! Unit tests for move-only [`PublishSuccessorInput`] validation, pre-effect single-use recovery, non-decoding slot form projections, and secret-free diagnostics in [`super`].

use std::error::Error;

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{ClaimStageInputSlot, ClaimStageOperation, SidecarMutationPolicy};
use crate::error::{
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides, ClaimStageError,
    ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams, ClaimStageSlot,
    ClaimStageUnconsumedInputs, PublishSuccessorUnconsumedInputsOverrides,
    build_bounded_recovered_piece_group_keys, build_publish_successor_unconsumed_inputs,
};

use super::interface::{PublishSuccessorInput, PublishSuccessorInputConstructorParams};
use super::mock::{
    ClaimStageSidecarBundleConstructorParamsOverrides,
    PublishSuccessorInputConstructorParamsOverrides, build_claim_stage_sidecar_bundle,
    build_publish_successor_input_constructor_params,
};

struct PublishRefusalCase {
    name: &'static str,
    branch_tag: &'static str,
    params: PublishSuccessorInputConstructorParams,
    expected_slot: ClaimStageInputSlot,
    expected_intent: SignedIntentFormDescriptor,
    expected_key_form: PieceGroupKeyFormDescriptor,
}

fn assert_pre_effect_refusal(
    case_name: &str,
    actual: ClaimStageError,
    detail: ClaimStagePreEffectRefusalDetail,
    expected_for_outer: ClaimStageUnconsumedInputs,
    expected_for_extract: ClaimStageUnconsumedInputs,
) {
    let expected = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail,
        unconsumed_inputs: expected_for_outer,
    });
    assert_eq!(actual, expected, "case `{case_name}` outer error mismatch");
    assert!(
        actual.source().is_none(),
        "case `{case_name}` expected source() == None"
    );
    assert_eq!(
        actual.into_unconsumed_inputs(),
        expected_for_extract,
        "case `{case_name}` extracted unconsumed inputs mismatch"
    );
}

/// Covers: PC-05, CD-06, LC-09, X33, BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE, BRANCH-PUBLISH-SUCCESSOR-INPUT-VALID
/// Contract: PublishSuccessorInput::try_new refuses chain mismatch, mismatched piece-group-key counter layout, wrong ciphertext root role, invalid ciphertext locators, and invalid/under-count/duplicate/wrong-policy sidecar bundles while returning moved intent, deployment_id, and piece_group_keys intact, and admits valid inputs with 4-slot projections.
/// Arrange: invalid PublishSuccessorInputConstructorParams covering each refusal condition plus valid 2-set params.
/// Act: invoke PublishSuccessorInput::try_new across all cases and verify single-use recovery and valid projections/diagnostics.
/// Assert: every refusal matches the whole expected ClaimStageError with source() == None and exact recovered PublishSuccessor unconsumed inputs; valid input projects 4 slots, exposes readers, formats secret-free Display/Debug, and recovers moved wrappers.
#[test]
fn publish_successor_input_validates_all_invariants_and_recovers_single_use_wrappers() {
    // Arrange
    let dup_bundle =
        build_claim_stage_sidecar_bundle(ClaimStageSidecarBundleConstructorParamsOverrides {
            mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
            ..Default::default()
        });
    let invalid_cases = [
        PublishRefusalCase {
            name: "chain_mismatch",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::Intent,
            expected_intent: SignedIntentFormDescriptor::EvmEip712,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        PublishRefusalCase {
            name: "mismatched_piece_group_key_layout",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    piece_group_keys: Some(build_bounded_recovered_piece_group_keys(
                        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
                            piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                                    ),
                                    view: None,
                                },
                            )]),
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SuccessorDeployment,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        },
        PublishRefusalCase {
            name: "wrong_ciphertext_root_role",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    ciphertext_root: Some(build_merkle_root_product(
                        MerkleRootProductConstructorParamsOverrides {
                            form: Some(MerkleRootForm::Sidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SuccessorDeployment,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        PublishRefusalCase {
            name: "wrong_ciphertext_locator_scope",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    ciphertext_locators: Some(vec![build_swarm_locator_product(
                        SwarmLocatorProductConstructorParamsOverrides {
                            form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            }),
                            view: None,
                        },
                    )]),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SuccessorDeployment,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        PublishRefusalCase {
            name: "under_count_sidecar_bundles",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    sidecar_bundles: Some(vec![build_claim_stage_sidecar_bundle(
                        ClaimStageSidecarBundleConstructorParamsOverrides {
                            mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SidecarBundle,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        PublishRefusalCase {
            name: "duplicate_sidecar_bundle_digest",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    sidecar_bundles: Some(vec![dup_bundle.clone(), dup_bundle]),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SidecarBundle,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        PublishRefusalCase {
            name: "wrong_sidecar_mutation_policy",
            branch_tag: "BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_publish_successor_input_constructor_params(
                PublishSuccessorInputConstructorParamsOverrides {
                    sidecar_bundles: Some(vec![
                        build_claim_stage_sidecar_bundle(
                            ClaimStageSidecarBundleConstructorParamsOverrides {
                                parameter_set_digest: Some(build_parameter_set_digest(
                                    ParameterSetDigestConstructorParamsOverrides {
                                        view: Some(build_parameter_set_digest_view(
                                            ParameterSetDigestViewOverrides {
                                                bytes: Some([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                        build_claim_stage_sidecar_bundle(
                            ClaimStageSidecarBundleConstructorParamsOverrides {
                                parameter_set_digest: Some(build_parameter_set_digest(
                                    ParameterSetDigestConstructorParamsOverrides {
                                        view: Some(build_parameter_set_digest_view(
                                            ParameterSetDigestViewOverrides {
                                                bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    ]),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::SidecarBundle,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
    ];
    let valid_params = build_publish_successor_input_constructor_params(Default::default());

    // Act
    let refusal_cases = invalid_cases.map(|case| {
        (
            case.name,
            case.branch_tag,
            PublishSuccessorInput::try_new(case.params).unwrap_err(),
            case.expected_slot,
            case.expected_intent,
            case.expected_key_form,
        )
    });
    let valid = PublishSuccessorInput::try_new(valid_params).expect("valid publish successor");
    let forms = valid.input_slot_forms();
    let rendered = valid.to_string();
    let debug_rendered = format!("{valid:?}");

    // Assert
    for (case_name, _branch_tag, err, expected_slot, expected_intent, expected_key_form) in
        refusal_cases
    {
        let [expected_outer, expected_extract] = std::array::from_fn(|_| {
            ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
                build_publish_successor_unconsumed_inputs(
                    PublishSuccessorUnconsumedInputsOverrides {
                        intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(expected_intent),
                                view: None,
                            },
                        )),
                        piece_group_keys: Some(build_bounded_recovered_piece_group_keys(
                            BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
                                piece_group_keys: Some(vec![
                                    build_single_use_piece_group_key_product(
                                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                            form_descriptor: Some(expected_key_form),
                                            view: None,
                                        },
                                    ),
                                ]),
                            },
                        )),
                        ..Default::default()
                    },
                ),
            ))
        });
        assert_pre_effect_refusal(
            case_name,
            err,
            ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::PublishSuccessor,
                expected_slot: ClaimStageSlot::Input(expected_slot),
            },
            expected_outer,
            expected_extract,
        );
    }
    assert_eq!(forms.len(), 4);
    assert_eq!(valid.sidecar_bundles().len(), 2);
    assert_eq!(valid.ciphertext_locators().len(), 1);
    assert_eq!(
        rendered,
        format!(
            "PublishSuccessorInput(intent={}, deployment_id_form={}, piece_group_keys=1, sidecar_bundles=2)",
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
            DeploymentIdFormDescriptor::CanonicalBytes64.name()
        )
    );
    assert!(debug_rendered.contains("PublishSuccessorInput"));
    assert!(!debug_rendered.contains("bytes"));
    assert_eq!(
        valid.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
            build_publish_successor_unconsumed_inputs(PublishSuccessorUnconsumedInputsOverrides {
                intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                )),
                ..Default::default()
            })
        ))
    );
} // publish_successor_input_validates_all_invariants_and_recovers_single_use_wrappers
