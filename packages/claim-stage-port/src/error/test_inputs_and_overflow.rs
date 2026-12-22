//! Unit tests for [`BoundedRecoveredPieceGroupKeys`], [`BoundedRecoveredPieceGroupKeysOverflowError`], [`ClaimStageUnconsumedInputs`], and [`ClaimStageUnconsumedInputForm`] in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    BoundedRecoveredPieceGroupKeys, ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs,
    MAX_RECOVERED_PIECE_GROUP_KEYS,
};
use super::mock::{
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides, ClaimEscrowUnconsumedInputsOverrides,
    PublishSuccessorUnconsumedInputsOverrides, SingleRecoveredPieceGroupKeyParamsOverrides,
    build_bounded_recovered_piece_group_keys,
    build_bounded_recovered_piece_group_keys_constructor_params,
    build_claim_escrow_unconsumed_inputs, build_publish_successor_unconsumed_inputs,
    build_replace_credential_unconsumed_inputs, build_single_recovered_piece_group_key_params,
};

/// Covers: PC-05, CD-06, XA-04, BRANCH-RECOVERED-KEYS-TRY-NEW-VALID, BRANCH-RECOVERED-KEYS-EMPTY-AND-SINGLE
/// Contract: BoundedRecoveredPieceGroupKeys admits 0..=MAX_RECOVERED_PIECE_GROUP_KEYS wrappers preserving order and repeated descriptors, and empty()/from_single() construct 0- and 1-key containers infallibly.
/// Arrange: an empty container, a single-key container via from_single, a 3-key container with repeated PieceGroupKeyFormDescriptor values, and a full MAX_RECOVERED_PIECE_GROUP_KEYS (1_024) container built directly from upstream builders.
/// Act: construct via empty, from_single, and try_new, inspect len/is_empty/as_slice/form_descriptors, and extract via into_vec.
/// Assert: all lengths, emptiness flags, ordered form descriptors (with repeats), constant-time equality, and recovered vector lengths match exactly.
#[test]
fn bounded_recovered_piece_group_keys_admits_valid_ranges_and_preserves_order() {
    // Arrange
    let empty_keys = BoundedRecoveredPieceGroupKeys::empty();
    let single_params = build_single_recovered_piece_group_key_params(Default::default());
    let ordered_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(vec![
                build_single_use_piece_group_key_product(Default::default()),
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                            ..Default::default()
                        })),
                    },
                ),
                build_single_use_piece_group_key_product(Default::default()),
            ]),
        },
    );
    let ordered_copy_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(vec![
                build_single_use_piece_group_key_product(Default::default()),
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                            ..Default::default()
                        })),
                    },
                ),
                build_single_use_piece_group_key_product(Default::default()),
            ]),
        },
    );
    let max_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..MAX_RECOVERED_PIECE_GROUP_KEYS)
                    .map(|_| build_single_use_piece_group_key_product(Default::default()))
                    .collect(),
            ),
        },
    );

    // Act
    let single_keys = BoundedRecoveredPieceGroupKeys::from_single(single_params);
    let ordered_admitted = BoundedRecoveredPieceGroupKeys::try_new(ordered_params)
        .expect("three keys must fit within MAX_RECOVERED_PIECE_GROUP_KEYS");
    let ordered_copy =
        BoundedRecoveredPieceGroupKeys::try_new(ordered_copy_params).expect("matching three keys");
    let max_admitted = BoundedRecoveredPieceGroupKeys::try_new(max_params)
        .expect("1_024 keys is the inclusive ceiling");

    // Assert
    assert!(empty_keys.is_empty());
    assert_eq!(empty_keys.len(), 0);
    assert!(empty_keys.as_slice().is_empty());
    assert!(empty_keys.form_descriptors().is_empty());
    assert!(empty_keys.into_vec().is_empty());

    assert!(!single_keys.is_empty());
    assert_eq!(single_keys.len(), 1);
    assert_eq!(single_keys.as_slice().len(), 1);
    assert_eq!(single_keys.into_vec().len(), 1);

    assert_eq!(ordered_admitted, ordered_copy);
    assert_eq!(
        ordered_admitted.form_descriptors(),
        vec![
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        ]
    );
    assert_eq!(ordered_admitted.into_vec().len(), 3);

    assert_eq!(max_admitted.len(), MAX_RECOVERED_PIECE_GROUP_KEYS);
    assert_eq!(
        max_admitted.into_vec().len(),
        MAX_RECOVERED_PIECE_GROUP_KEYS
    );
} // bounded_recovered_piece_group_keys_admits_valid_ranges_and_preserves_order

/// Covers: PC-05, CD-06, XA-04, BRANCH-RECOVERED-KEYS-TRY-NEW-OVERFLOW, BRANCH-RECOVERED-KEYS-OVERFLOW-ERROR-RECOVERY-AND-DISPLAY
/// Contract: BoundedRecoveredPieceGroupKeys::try_new refuses vectors exceeding MAX_RECOVERED_PIECE_GROUP_KEYS while returning every moved SingleUsePieceGroupKeyProduct intact inside BoundedRecoveredPieceGroupKeysOverflowError with secret-free formatting, outer equality, and source() == None.
/// Arrange: two overflowing vectors of MAX_RECOVERED_PIECE_GROUP_KEYS + 1 (1_025) keys sharing the same form descriptors (with distinct secret fill bytes 0x5A vs 0x7B) and a third vector with a differing final form descriptor.
/// Act: call BoundedRecoveredPieceGroupKeys::try_new on all three, compare overflow errors, format Display and Debug, inspect source(), and recover keys via into_unconsumed_piece_group_keys.
/// Assert: actual_count is 1_025, max_count is 1_024, outer equality matches identical form sequences regardless of secret bytes and distinguishes differing form sequences, Display/Debug contain counts and form descriptors without secret bytes (hex or decimal), source is None, and into_unconsumed_piece_group_keys returns all 1_025 intact keys.
#[test]
fn bounded_recovered_piece_group_keys_overflow_preserves_keys_and_formats_safely() {
    // Arrange
    let overflow_count = MAX_RECOVERED_PIECE_GROUP_KEYS + 1;
    let first_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..overflow_count)
                    .map(|_| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                view: Some(build_piece_group_key_view(
                                    PieceGroupKeyViewOverrides {
                                        key_material: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::PieceGroupKey {
                                                        declared_byte_length:
                                                            AES_256_PIECE_GROUP_KEY_BYTES,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![
                                                    0x5A_u8;
                                                    AES_256_PIECE_GROUP_KEY_BYTES
                                                ]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
        },
    );
    let second_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..overflow_count)
                    .map(|_| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                view: Some(build_piece_group_key_view(
                                    PieceGroupKeyViewOverrides {
                                        key_material: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::PieceGroupKey {
                                                        declared_byte_length:
                                                            AES_256_PIECE_GROUP_KEY_BYTES,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![
                                                    0x7B_u8;
                                                    AES_256_PIECE_GROUP_KEY_BYTES
                                                ]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
        },
    );
    let mut third_vec: Vec<_> = (0..MAX_RECOVERED_PIECE_GROUP_KEYS)
        .map(|_| build_single_use_piece_group_key_product(Default::default()))
        .collect();
    third_vec.push(build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                ..Default::default()
            })),
        },
    ));
    let third_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(third_vec),
        },
    );
    let expected_first_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![0x5A_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                    },
                )),
                ..Default::default()
            })),
            ..Default::default()
        },
    );

    // Act
    let first_err = BoundedRecoveredPieceGroupKeys::try_new(first_params)
        .expect_err("1_025 keys must overflow");
    let second_err = BoundedRecoveredPieceGroupKeys::try_new(second_params)
        .expect_err("1_025 keys must overflow");
    let third_err = BoundedRecoveredPieceGroupKeys::try_new(third_params)
        .expect_err("1_025 keys must overflow");
    let display_text = first_err.to_string();
    let debug_text = format!("{first_err:?}");

    // Assert
    assert_eq!(first_err.actual_count(), overflow_count);
    assert_eq!(first_err.max_count(), MAX_RECOVERED_PIECE_GROUP_KEYS);
    assert_eq!(first_err.form_descriptors().len(), overflow_count);
    assert_eq!(first_err, second_err);
    assert_ne!(first_err, third_err);
    assert!(first_err.source().is_none());
    assert!(display_text.contains("1025"));
    assert!(display_text.contains("1024"));
    assert!(display_text.contains("SixtyFourIvSixtyFour"));
    assert!(debug_text.contains("BoundedRecoveredPieceGroupKeysOverflowError"));
    assert!(debug_text.contains("SixtyFourIvSixtyFour"));
    assert!(!display_text.contains("5a5a5a5a"));
    assert!(!debug_text.contains("5a5a5a5a"));
    assert!(!display_text.contains("90, 90, 90, 90"));
    assert!(!debug_text.contains("90, 90, 90, 90"));
    let recovered = first_err.into_unconsumed_piece_group_keys();
    assert_eq!(recovered.len(), overflow_count);
    assert_eq!(recovered[0], expected_first_key);
} // bounded_recovered_piece_group_keys_overflow_preserves_keys_and_formats_safely

/// Covers: PC-03, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-UNCONSUMED-INPUTS-FORM-SUMMARY-NONE, BRANCH-UNCONSUMED-INPUTS-FORM-SUMMARY-POPULATED, BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-ONLY
/// Contract: ClaimStageUnconsumedInputs and its inner bundles project exact ClaimStageUnconsumedInputForm summaries, emptiness flags, saturating recovered_count values, form-only Debug/Display output, and test-support constant-time equality across None and all four populated arms.
/// Arrange: None, ClaimEscrow (with and without handover_secret), SignedIntentOnly, PublishSuccessor (0 keys and 2 keys with secret fill bytes 0x61/0x62), ReplaceCredential, inner bundles, and key constructor params.
/// Act: inspect form_summary, from_unconsumed_inputs, is_empty, recovered_count, Debug/Display renderings of both outer enum and inner bundles, and test-support PartialEq comparisons.
/// Assert: every form summary, recovered_count (0, 3, 2, 1, 2, 4, 4), is_empty flag, equality/inequality comparison, and form-only diagnostic formatting matches contract with expected form names and zero secret bytes rendered.
#[test]
fn unconsumed_inputs_form_summary_counts_equality_and_form_only_formatting() {
    // Arrange
    let none_inputs = ClaimStageUnconsumedInputs::None;
    let escrow_bundle = build_claim_escrow_unconsumed_inputs(Default::default());
    let escrow_with_handover = ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
        build_claim_escrow_unconsumed_inputs(Default::default()),
    ));
    let escrow_with_handover_dup = ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
        build_claim_escrow_unconsumed_inputs(Default::default()),
    ));
    let escrow_without_handover = ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
        build_claim_escrow_unconsumed_inputs(ClaimEscrowUnconsumedInputsOverrides {
            handover_secret: Some(None),
            ..Default::default()
        }),
    ));
    let intent_only = ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(
        build_signed_intent_product(Default::default()),
    ));
    let intent_only_dup = ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(
        build_signed_intent_product(Default::default()),
    ));
    let successor_empty_keys = ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
        build_publish_successor_unconsumed_inputs(PublishSuccessorUnconsumedInputsOverrides {
            piece_group_keys: Some(BoundedRecoveredPieceGroupKeys::empty()),
            ..Default::default()
        }),
    ));
    let successor_two_keys_bundle = build_publish_successor_unconsumed_inputs(Default::default());
    let successor_two_keys = ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
        build_publish_successor_unconsumed_inputs(PublishSuccessorUnconsumedInputsOverrides {
            piece_group_keys: Some(build_bounded_recovered_piece_group_keys(
                BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
                    piece_group_keys: Some(vec![
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                view: Some(build_piece_group_key_view(
                                    PieceGroupKeyViewOverrides {
                                        key_material: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::PieceGroupKey {
                                                        declared_byte_length:
                                                            AES_256_PIECE_GROUP_KEY_BYTES,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![
                                                    0x61_u8;
                                                    AES_256_PIECE_GROUP_KEY_BYTES
                                                ]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                view: Some(build_piece_group_key_view(
                                    PieceGroupKeyViewOverrides {
                                        key_material: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::PieceGroupKey {
                                                        declared_byte_length:
                                                            AES_256_PIECE_GROUP_KEY_BYTES,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![
                                                    0x62_u8;
                                                    AES_256_PIECE_GROUP_KEY_BYTES
                                                ]),
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    ]),
                },
            )),
            ..Default::default()
        }),
    ));
    let replace_bundle = build_replace_credential_unconsumed_inputs(Default::default());
    let replace = ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
        build_replace_credential_unconsumed_inputs(Default::default()),
    ));
    let replace_dup = ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
        build_replace_credential_unconsumed_inputs(Default::default()),
    ));
    let single_param = build_single_recovered_piece_group_key_params(
        SingleRecoveredPieceGroupKeyParamsOverrides {
            piece_group_key: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                }),
                                secret_bytes: Some(vec![0x63_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                            },
                        )),
                        ..Default::default()
                    })),
                },
            )),
        },
    );
    let keys_ctor_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides::default(),
    );
    let built_keys = build_bounded_recovered_piece_group_keys(Default::default());

    // Act
    let none_form = ClaimStageUnconsumedInputForm::from_unconsumed_inputs(&none_inputs);
    let escrow_with_form = escrow_with_handover.form_summary();
    let escrow_without_form = escrow_without_handover.form_summary();
    let intent_form = intent_only.form_summary();
    let successor_empty_form = successor_empty_keys.form_summary();
    let successor_two_form = successor_two_keys.form_summary();
    let replace_form = replace.form_summary();
    let escrow_bundle_display = format!("{escrow_bundle}");
    let escrow_bundle_debug = format!("{escrow_bundle:?}");
    let successor_bundle_display = format!("{successor_two_keys_bundle}");
    let successor_bundle_debug = format!("{successor_two_keys_bundle:?}");
    let replace_bundle_display = format!("{replace_bundle}");
    let replace_bundle_debug = format!("{replace_bundle:?}");
    let keys_ctor_debug = format!("{keys_ctor_params:?}");
    let formatted_all = [
        format!("{none_inputs}"),
        format!("{none_inputs:?}"),
        format!("{escrow_with_handover}"),
        format!("{escrow_with_handover:?}"),
        format!("{intent_only}"),
        format!("{intent_only:?}"),
        format!("{successor_two_keys}"),
        format!("{successor_two_keys:?}"),
        format!("{replace}"),
        format!("{replace:?}"),
        format!("{single_param:?}"),
        format!("{built_keys}"),
        format!("{built_keys:?}"),
        escrow_bundle_display.clone(),
        escrow_bundle_debug.clone(),
        successor_bundle_display.clone(),
        successor_bundle_debug.clone(),
        replace_bundle_display.clone(),
        replace_bundle_debug.clone(),
        keys_ctor_debug.clone(),
    ];

    // Assert
    assert!(none_inputs.is_empty());
    assert!(none_form.is_empty());
    assert_eq!(none_inputs.recovered_count(), 0);
    assert_eq!(none_form, ClaimStageUnconsumedInputForm::None);
    assert_ne!(none_inputs, intent_only);

    assert!(!escrow_with_handover.is_empty());
    assert!(!escrow_with_form.is_empty());
    assert_eq!(escrow_with_handover.recovered_count(), 3);
    assert_eq!(escrow_with_handover, escrow_with_handover_dup);
    assert_ne!(escrow_with_handover, escrow_without_handover);
    assert_eq!(
        escrow_with_form,
        ClaimStageUnconsumedInputForm::ClaimEscrow {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            handover_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        }
    );
    assert_eq!(escrow_without_handover.recovered_count(), 2);
    assert_eq!(
        escrow_without_form,
        ClaimStageUnconsumedInputForm::ClaimEscrow {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            handover_secret_form: None,
        }
    );

    assert_eq!(intent_only.recovered_count(), 1);
    assert_eq!(intent_only, intent_only_dup);
    assert_eq!(
        intent_form,
        ClaimStageUnconsumedInputForm::SignedIntentOnly {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
        }
    );

    assert_eq!(successor_empty_keys.recovered_count(), 2);
    assert_eq!(
        successor_empty_form,
        ClaimStageUnconsumedInputForm::PublishSuccessor {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            piece_group_key_forms: Vec::new(),
        }
    );
    assert_eq!(successor_two_keys.recovered_count(), 4);
    assert_ne!(successor_empty_keys, successor_two_keys);
    assert_eq!(
        successor_two_form,
        ClaimStageUnconsumedInputForm::PublishSuccessor {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            piece_group_key_forms: vec![
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            ],
        }
    );

    assert_eq!(replace.recovered_count(), 4);
    assert_eq!(replace, replace_dup);
    assert_eq!(
        replace_form,
        ClaimStageUnconsumedInputForm::ReplaceCredential {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            witness_form: ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
            wrap_coins_form: WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        }
    );

    assert!(escrow_bundle_display.contains("BaseDualSigned"));
    assert!(escrow_bundle_debug.contains("ClaimEscrowUnconsumedInputs"));
    assert!(successor_bundle_display.contains("CanonicalBytes64"));
    assert!(successor_bundle_debug.contains("PublishSuccessorUnconsumedInputs"));
    assert!(replace_bundle_display.contains("BonehBoyenBls12_381Asset"));
    assert!(replace_bundle_debug.contains("ReplaceCredentialUnconsumedInputs"));
    assert!(keys_ctor_debug.contains("BoundedRecoveredPieceGroupKeysConstructorParams"));

    for rendered in &formatted_all {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("61616161"));
        assert!(!rendered.contains("62626262"));
        assert!(!rendered.contains("63636363"));
        assert!(!rendered.contains("97, 97, 97, 97"));
        assert!(!rendered.contains("98, 98, 98, 98"));
        assert!(!rendered.contains("99, 99, 99, 99"));
    }
} // unconsumed_inputs_form_summary_counts_equality_and_form_only_formatting
