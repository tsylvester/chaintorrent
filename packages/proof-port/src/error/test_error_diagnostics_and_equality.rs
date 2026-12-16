//! Unit tests for [`super::DeliveryProofError`] outer `PartialEq`/`Eq` semantics and secret-free `Debug`/`Display` rendering.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{DeliveryProofIdentifier, DeliveryProofOperationKind};

use super::{
    DeliveryProofErrorContextOverrides, DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope,
    DeliveryProofPreEffectDisposition, DeliveryProofSampleMemberErrorOverrides,
    DeliveryProofUnconsumedInputs, DeliveryProofUnconsumedInputsOverrides,
    build_delivery_proof_error, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error, build_delivery_proof_unconsumed_inputs,
};

/// Covers: CR-09, BRANCH-ERROR-OUTER-EQUALITY-MATCH
/// Contract: outer PartialEq on DeliveryProofError returns true when disposition, context, descriptor summaries, and cause arm match, even when opaque member sources or wrapped secret bytes differ.
/// Arrange: two MemberSource errors carrying distinct concrete error instances and distinct secret bytes under identical descriptors, plus two RefusalDetail errors with equal details.
/// Act: evaluate outer PartialEq across both pairs.
/// Assert: both pairs compare equal under outer PartialEq.
#[test]
fn outer_error_equality_matches_across_distinct_opaque_sources_and_identical_refusal_details() {
    // Arrange
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let inputs_alpha =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            single_use_wrapper: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 32]),
                        },
                    ))),
                },
            ))),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let inputs_beta =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            single_use_wrapper: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x22_u8; 32]),
                        },
                    ))),
                },
            ))),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let member_error_alpha = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    sample_sequence: Some(100_u32),
                    ..DeliveryProofSampleMemberErrorOverrides::default()
                },
            )),
            unconsumed_inputs: inputs_alpha,
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let member_error_beta = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(std::fmt::Error),
            unconsumed_inputs: inputs_beta,
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let refusal_left = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ClaimedSingleUseOutput),
        ..DeliveryProofErrorOverrides::default()
    });
    let refusal_right = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ClaimedSingleUseOutput),
        ..DeliveryProofErrorOverrides::default()
    });

    // Act
    let member_equal = member_error_alpha == member_error_beta;
    let refusal_equal = refusal_left == refusal_right;

    // Assert
    assert!(member_equal);
    assert!(refusal_equal);
} // outer_error_equality_matches_across_distinct_opaque_sources_and_identical_refusal_details

/// Covers: CR-09, BRANCH-ERROR-OUTER-EQUALITY-MISMATCH
/// Contract: outer PartialEq on DeliveryProofError returns false when disposition, context, unconsumed_input_descriptors(), cause arm, or refusal detail differs.
/// Arrange: baseline MemberSource and RefusalDetail errors alongside peers differing in disposition, context, descriptors, cause arm, or refusal detail.
/// Act: evaluate outer PartialEq against each differing peer.
/// Assert: every mismatched pair returns false.
#[test]
fn outer_error_equality_detects_disposition_context_descriptor_cause_arm_and_detail_mismatches() {
    // Arrange
    let baseline = build_delivery_proof_error(DeliveryProofErrorOverrides::default());
    let different_disposition = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides::default(),
            )),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let different_context = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(build_delivery_proof_error_context(
            DeliveryProofErrorContextOverrides {
                operation: Some(Some(DeliveryProofOperationKind::Verify)),
                ..DeliveryProofErrorContextOverrides::default()
            },
        )),
        ..DeliveryProofErrorOverrides::default()
    });
    let different_descriptors = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides::default(),
            )),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let different_cause_arm = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::PayloadKeyMismatch {
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let different_refusal_detail = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::UnselectedMember {
            disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
            identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });

    // Act
    let eq_disposition = baseline == different_disposition;
    let eq_context = baseline == different_context;
    let eq_descriptors = baseline == different_descriptors;
    let eq_cause_arm = baseline == different_cause_arm;
    let eq_detail = different_cause_arm == different_refusal_detail;

    // Assert
    assert!(!eq_disposition);
    assert!(!eq_context);
    assert!(!eq_descriptors);
    assert!(!eq_cause_arm);
    assert!(!eq_detail);
} // outer_error_equality_detects_disposition_context_descriptor_cause_arm_and_detail_mismatches

/// Covers: CR-09, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on DeliveryProofError render disposition spelling, context, cause, and unconsumed input form descriptors without reading or emitting wrapped secret bytes.
/// Arrange: one MemberSource error and one PayloadKeyMismatch error each carrying a SingleUseWrapper with secret bytes "ERROR_LEVEL_SECRET_CANARY_BYTES!".
/// Act: format both errors via std::fmt::Debug and std::fmt::Display.
/// Assert: formatted texts include disposition spellings, member/refusal diagnostics, and descriptor summaries while omitting ASCII and hex secret canary bytes.
#[test]
fn error_debug_and_display_render_secret_free_diagnostics_for_member_and_refusal_causes() {
    // Arrange
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let member_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    sample_sequence: Some(77_u32),
                    ..DeliveryProofSampleMemberErrorOverrides::default()
                },
            )),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    single_use_wrapper: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(
                                        b"ERROR_LEVEL_SECRET_CANARY_BYTES!".to_vec(),
                                    ),
                                },
                            ))),
                        },
                    ))),
                    ..DeliveryProofUnconsumedInputsOverrides::default()
                },
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let refusal_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::PayloadKeyMismatch {
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    single_use_wrapper: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(
                                        b"ERROR_LEVEL_SECRET_CANARY_BYTES!".to_vec(),
                                    ),
                                },
                            ))),
                        },
                    ))),
                    ..DeliveryProofUnconsumedInputsOverrides::default()
                },
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });

    // Act
    let member_debug = format!("{member_error:?}");
    let member_display = format!("{member_error}");
    let refusal_debug = format!("{refusal_error:?}");
    let refusal_display = format!("{refusal_error}");

    // Assert
    assert!(member_debug.contains("value_refusal"));
    assert!(member_debug.contains("77"));
    assert!(member_debug.contains("C12MpCat5AssetMint"));
    assert!(member_debug.contains("ProtocolWitness"));
    assert!(member_display.contains("value_refusal"));
    assert!(member_display.contains("77"));
    assert!(member_display.contains("reissue_witness_c12_mp_cat5_asset_mint"));
    assert!(member_display.contains("asset_scope:protocol_witness:memory_only:32B"));
    assert!(refusal_debug.contains("value_refusal"));
    assert!(refusal_debug.contains("KeyPayloadMismatch"));
    assert!(refusal_debug.contains("C12MpCat5AssetMint"));
    assert!(refusal_debug.contains("ProtocolWitness"));
    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("payload"));
    assert!(refusal_display.contains("reissue_witness_c12_mp_cat5_asset_mint"));
    assert!(refusal_display.contains("asset_scope:protocol_witness:memory_only:32B"));
    assert!(!member_debug.contains("ERROR_LEVEL_SECRET_CANARY_BYTES"));
    assert!(!member_display.contains("ERROR_LEVEL_SECRET_CANARY_BYTES"));
    assert!(!refusal_debug.contains("ERROR_LEVEL_SECRET_CANARY_BYTES"));
    assert!(!refusal_display.contains("ERROR_LEVEL_SECRET_CANARY_BYTES"));
    assert!(!member_debug.to_ascii_lowercase().contains("4552524f"));
    assert!(!member_display.to_ascii_lowercase().contains("4552524f"));
    assert!(!refusal_debug.to_ascii_lowercase().contains("4552524f"));
    assert!(!refusal_display.to_ascii_lowercase().contains("4552524f"));
} // error_debug_and_display_render_secret_free_diagnostics_for_member_and_refusal_causes
