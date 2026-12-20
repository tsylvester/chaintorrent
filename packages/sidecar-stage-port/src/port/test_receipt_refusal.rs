//! Unit tests proving `into_receipt_form_refusal_error` whole-error construction and single-use key recovery across all four operations.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyViewOverrides, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_piece_group_key_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::build_single_use_deployment_id;

use crate::declaration::{
    SidecarDeploymentIdentityInput, SidecarEncapsulatedKeyInput, SidecarInputSlot,
    SidecarPieceGroupKeyInput, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarUnconsumedSingleUseItem,
};
use crate::error::{
    PreEffectRefusalErrorParams, PreEffectSidecarDisposition, PreEffectSidecarRefusalDetail,
    SidecarStageDisposition, SidecarStageError, SidecarStageRefusalDetail,
    SidecarUnconsumedItemDescriptor,
};

use super::{
    BuildHeaderSidecarInputOverrides, BuildHeaderSidecarPayloadOverrides,
    ReceiptFormRefusalParamsOverrides, SidecarStageInput, UnwrapPieceGroupKeyInputOverrides,
    WrapPieceGroupKeyInputOverrides, WrapPieceGroupKeyPayloadOverrides,
    build_build_header_sidecar_input, build_build_header_sidecar_payload,
    build_receipt_form_refusal_params, build_unwrap_piece_group_key_input,
    build_validate_manifest_and_sidecar_payload, build_wrap_piece_group_key_input,
    build_wrap_piece_group_key_payload,
};

/// Covers: CR-06, EC-01, BRANCH-INTO-RECEIPT-FORM-REFUSAL-ERROR
/// Contract: into_receipt_form_refusal_error consumes any per-operation *Input, *Payload, or SidecarStageInput and constructs SidecarStageError with ValueRefusal, matching operation, member_identifier, ReceiptFormRefusal { expected_slot }, and all unconsumed single-use inputs recoverable via into_recovered_keys.
/// Arrange: ReceiptFormRefusalParams and inputs/payloads across all four operations carrying single-use wrappers where applicable.
/// Act: invoke into_receipt_form_refusal_error on Wrap, Unwrap, Build, Validate, and unified SidecarStageInput variants, then consume via into_recovered_keys.
/// Assert: every returned SidecarStageError equals the expected whole SidecarStageError constructed via SidecarStageError::from_pre_effect_refusal and recovers all unconsumed single-use wrappers intact.
#[test]
fn into_receipt_form_refusal_error_builds_expected_whole_error_and_recovers_single_use_keys() {
    // Arrange
    let encap_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let pgk_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let params = build_receipt_form_refusal_params(ReceiptFormRefusalParamsOverrides {
        member_identifier: Some(Some(SidecarStageIdentifier::SidecarStage)),
        expected_slot: Some(SidecarInputSlot::PieceGroupKey),
    });
    let encap_marker = *b"REFUSAL_ENCAP_MARKER_00000000001REFUSAL_ENCAP_MARKER_00000000001";
    let pgk_marker = *b"REFUSAL_PGK_MARKER_0000000000002";

    let wrap_payload = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
            WrapPieceGroupKeyInputOverrides {
                encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                ),
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(encap_form),
                                        secret_bytes: Some(encap_marker.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                        },
                    ),
                )),
                piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(pgk_form),
                                        secret_bytes: Some(pgk_marker.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let unwrap_stage = SidecarStageInput::UnwrapPieceGroupKey(build_unwrap_piece_group_key_input(
        UnwrapPieceGroupKeyInputOverrides {
            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(encap_form),
                                    secret_bytes: Some(encap_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                    },
                ),
            )),
            ..Default::default()
        },
    ));
    let build_payload = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                    build_single_use_deployment_id(Default::default()),
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let validate_payload = build_validate_manifest_and_sidecar_payload(Default::default());

    let expected_wrap_err =
        SidecarStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectSidecarDisposition::ValueRefusal,
            operation: Some(SidecarStageOperationKind::WrapPieceGroupKey),
            member_identifier: params.member_identifier,
            detail: PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: params.expected_slot,
            },
            unconsumed_single_use_inputs: vec![
                SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                ),
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(encap_form),
                                        secret_bytes: Some(encap_marker.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                        },
                    ),
                ),
                SidecarUnconsumedSingleUseItem::PieceGroupKey(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(pgk_form),
                                        secret_bytes: Some(pgk_marker.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                            ..Default::default()
                        },
                    ),
                ),
            ],
        });
    let expected_unwrap_err =
        SidecarStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectSidecarDisposition::ValueRefusal,
            operation: Some(SidecarStageOperationKind::UnwrapPieceGroupKey),
            member_identifier: params.member_identifier,
            detail: PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: params.expected_slot,
            },
            unconsumed_single_use_inputs: vec![SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(encap_form),
                                    secret_bytes: Some(encap_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                    },
                ),
            )],
        });
    let expected_build_err =
        SidecarStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectSidecarDisposition::ValueRefusal,
            operation: Some(SidecarStageOperationKind::BuildHeaderSidecar),
            member_identifier: params.member_identifier,
            detail: PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: params.expected_slot,
            },
            unconsumed_single_use_inputs: vec![SidecarUnconsumedSingleUseItem::DeploymentIdentity(
                build_single_use_deployment_id(Default::default()),
            )],
        });
    let expected_validate_err =
        SidecarStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectSidecarDisposition::ValueRefusal,
            operation: Some(SidecarStageOperationKind::ValidateManifestAndSidecar),
            member_identifier: params.member_identifier,
            detail: PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: params.expected_slot,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let wrap_err = wrap_payload.into_receipt_form_refusal_error(params);
    let unwrap_err = unwrap_stage.into_receipt_form_refusal_error(params);
    let build_err = build_payload.into_receipt_form_refusal_error(params);
    let validate_err = validate_payload.into_receipt_form_refusal_error(params);

    // Assert
    assert_eq!(wrap_err, expected_wrap_err);
    assert_eq!(
        wrap_err.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        wrap_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::PieceGroupKey,
        })
    );
    assert_eq!(
        wrap_err.unconsumed_single_use_descriptors(),
        vec![
            SidecarUnconsumedItemDescriptor::EncapsulatedKey(
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset
            ),
            SidecarUnconsumedItemDescriptor::PieceGroupKey(
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
            ),
        ]
    );
    let wrap_recovered = wrap_err.into_recovered_keys();
    assert_eq!(wrap_recovered.encapsulated_keys.len(), 1);
    assert_eq!(wrap_recovered.piece_group_keys.len(), 1);
    assert_eq!(
        wrap_recovered.encapsulated_keys[0],
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(encap_form),
                            secret_bytes: Some(encap_marker.to_vec()),
                        },
                    )),
                    ..Default::default()
                })),
            },
        )
    );
    assert_eq!(
        wrap_recovered.piece_group_keys[0],
        build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(pgk_form),
                            secret_bytes: Some(pgk_marker.to_vec()),
                        },
                    )),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
    );

    assert_eq!(unwrap_err, expected_unwrap_err);
    assert_eq!(build_err, expected_build_err);
    assert_eq!(validate_err, expected_validate_err);
} // into_receipt_form_refusal_error_builds_expected_whole_error_and_recovers_single_use_keys
