//! Unit tests for [`FirstFinderStageUnconsumedInputs`] empty/overflow validation, `from_validated`, `summary`, `total_count`, `into_parts`, and secret-free `Debug`/`Display` in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    build_issuance_secret_product, build_reissue_witness_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use super::interface::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredSignedIntents,
    FirstFinderStageErrorValidationError, FirstFinderStageUnconsumedInputs,
    FirstFinderValidatedUnconsumedInputsParams, MAX_RECOVERED_ENCAPSULATED_KEYS,
    MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
};
use super::mock::{
    DeploymentIdAllocationUnconsumedInputsOverrides,
    FirstFinderStageUnconsumedInputsConstructorParamsOverrides,
    FirstFinderStageUnconsumedInputsOverrides, FirstFinderStageUnconsumedInputsPartsOverrides,
    FirstFinderStageUnconsumedInputsSummaryOverrides, IssuanceSecretUnconsumedInputsOverrides,
    MintReissueWitnessUnconsumedInputsOverrides, NonEmptyRecoveredEncapsulatedKeysOverrides,
    NonEmptyRecoveredPieceGroupKeysOverrides, NonEmptyRecoveredSignedIntentsOverrides,
    PayloadCipherIvUnconsumedInputsOverrides, SelfGrantWrapCoinsUnconsumedInputsOverrides,
    build_deployment_id_allocation_unconsumed_inputs, build_first_finder_stage_unconsumed_inputs,
    build_first_finder_stage_unconsumed_inputs_constructor_params,
    build_first_finder_stage_unconsumed_inputs_parts,
    build_first_finder_stage_unconsumed_inputs_summary, build_issuance_secret_unconsumed_inputs,
    build_mint_reissue_witness_unconsumed_inputs, build_non_empty_recovered_encapsulated_keys,
    build_non_empty_recovered_piece_group_keys, build_non_empty_recovered_signed_intents,
    build_payload_cipher_iv_unconsumed_inputs, build_self_grant_wrap_coins_unconsumed_inputs,
};

/// Covers: FF-04, FF-05, FF-06, FF-07, CR-05, BRANCH-UNCONSUMED-INPUTS-EMPTY-BUNDLE, BRANCH-UNCONSUMED-INPUTS-COUNT-EXCEEDS-MAXIMUM
/// Contract: FirstFinderStageUnconsumedInputs::try_new refuses all-empty bundles with EmptyUnconsumedInputsBundle and enforces collection ceilings in canonical slot order (piece_group_keys, encapsulated_keys, signed_intents).
/// Arrange: an all-empty parameter struct and overflowing parameter structs built via build_first_finder_stage_unconsumed_inputs_constructor_params where multiple collections exceed ceilings simultaneously.
/// Act: call FirstFinderStageUnconsumedInputs::try_new on each invalid input.
/// Assert: empty bundle returns EmptyUnconsumedInputsBundle, simultaneous piece_group_keys+encapsulated_keys overflow returns RecoveredPieceGroupKeyCountExceedsMaximum first, encapsulated_keys+signed_intents overflow returns RecoveredEncapsulatedKeyCountExceedsMaximum first, and signed_intents overflow returns RecoveredSignedIntentCountExceedsMaximum.
#[test]
fn unconsumed_inputs_try_new_refuses_empty_and_overflow_in_canonical_slot_order() {
    // Arrange
    let pgk_over_count = MAX_RECOVERED_PIECE_GROUP_KEYS.saturating_add(1);
    let enc_over_count = MAX_RECOVERED_ENCAPSULATED_KEYS.saturating_add(1);
    let intent_over_count = MAX_RECOVERED_SIGNED_INTENTS.saturating_add(1);
    let empty_params = build_first_finder_stage_unconsumed_inputs_constructor_params(
        FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
            deployment_id_allocation: Some(None),
            ..FirstFinderStageUnconsumedInputsConstructorParamsOverrides::default()
        },
    );
    let pgk_and_enc_over = build_first_finder_stage_unconsumed_inputs_constructor_params(
        FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..pgk_over_count)
                    .map(|_| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            encapsulated_keys: Some(
                (0..enc_over_count)
                    .map(|_| {
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            signed_intents: Some(
                (0..intent_over_count)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..FirstFinderStageUnconsumedInputsConstructorParamsOverrides::default()
        },
    );
    let enc_and_intent_over = build_first_finder_stage_unconsumed_inputs_constructor_params(
        FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
            deployment_id_allocation: Some(None),
            encapsulated_keys: Some(
                (0..enc_over_count)
                    .map(|_| {
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            signed_intents: Some(
                (0..intent_over_count)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..FirstFinderStageUnconsumedInputsConstructorParamsOverrides::default()
        },
    );
    let intent_over = build_first_finder_stage_unconsumed_inputs_constructor_params(
        FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
            deployment_id_allocation: Some(None),
            signed_intents: Some(
                (0..intent_over_count)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..FirstFinderStageUnconsumedInputsConstructorParamsOverrides::default()
        },
    );

    // Act
    let empty_res = FirstFinderStageUnconsumedInputs::try_new(empty_params);
    let pgk_and_enc_res = FirstFinderStageUnconsumedInputs::try_new(pgk_and_enc_over);
    let enc_and_intent_res = FirstFinderStageUnconsumedInputs::try_new(enc_and_intent_over);
    let intent_res = FirstFinderStageUnconsumedInputs::try_new(intent_over);

    // Assert
    assert_eq!(
        empty_res,
        Err(FirstFinderStageErrorValidationError::EmptyUnconsumedInputsBundle)
    );
    assert_eq!(
        pgk_and_enc_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                actual_count: pgk_over_count,
                max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
            }
        )
    );
    assert_eq!(
        enc_and_intent_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                actual_count: enc_over_count,
                max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
            }
        )
    );
    assert_eq!(
        intent_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                actual_count: intent_over_count,
                max_count: MAX_RECOVERED_SIGNED_INTENTS,
            }
        )
    );
} // unconsumed_inputs_try_new_refuses_empty_and_overflow_in_canonical_slot_order

/// Covers: FF-04, FF-05, FF-06, FF-07, CR-05, XA-04, BRANCH-UNCONSUMED-INPUTS-VALID-AND-FROM-VALIDATED, BRANCH-UNCONSUMED-INPUTS-SUMMARY-AND-EXTRACT
/// Contract: Every FirstFinderValidatedUnconsumedInputsParams arm and try_new constructs a valid bundle whose summary/total_count/Debug/Display expose form descriptors alone without raw secret bytes, and into_parts transfers full ownership back by move.
/// Arrange: all eight FirstFinderValidatedUnconsumedInputsParams arms plus a fully populated 8-slot bundle carrying an explicit ASCII secret marker inside payload_cipher_iv.
/// Act: construct bundles via from_validated and try_new, inspect summary, total_count, Debug, Display, and extract via into_parts.
/// Assert: all eight arms succeed with expected counts and form descriptors, Debug and Display omit the raw secret marker bytes, and into_parts returns all eight slots matching expected values.
#[test]
fn unconsumed_inputs_from_validated_and_summary_preserve_all_eight_slots_secret_free() {
    // Arrange
    let secret_marker = b"FF_UNCONSUMED_SECRET_MARKER_9988";
    let secret_form = SecretFormDescriptor::CipherState {
        declared_byte_length: secret_marker.len(),
    };
    let iv_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let marked_iv = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(iv_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        ))),
    });

    let full_bundle =
        build_first_finder_stage_unconsumed_inputs(FirstFinderStageUnconsumedInputsOverrides {
            deployment_id_allocation: Some(Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            ))),
            payload_cipher_iv: Some(Some(marked_iv)),
            issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ))),
            mint_reissue_witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                    view: None,
                },
            ))),
            self_grant_wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                },
            ))),
            piece_group_keys: Some(vec![
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                        view: None,
                    },
                ),
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        view: None,
                    },
                ),
            ]),
            encapsulated_keys: Some(vec![
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ),
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        view: None,
                    },
                ),
            ]),
            signed_intents: Some(vec![
                build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                }),
                build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: None,
                }),
            ]),
        });

    let all_arm_params = [
        FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(Box::new(
            build_deployment_id_allocation_unconsumed_inputs(
                DeploymentIdAllocationUnconsumedInputsOverrides::default(),
            ),
        )),
        FirstFinderValidatedUnconsumedInputsParams::PayloadCipherIv(Box::new(
            build_payload_cipher_iv_unconsumed_inputs(
                PayloadCipherIvUnconsumedInputsOverrides::default(),
            ),
        )),
        FirstFinderValidatedUnconsumedInputsParams::IssuanceSecret(Box::new(
            build_issuance_secret_unconsumed_inputs(
                IssuanceSecretUnconsumedInputsOverrides::default(),
            ),
        )),
        FirstFinderValidatedUnconsumedInputsParams::MintReissueWitness(Box::new(
            build_mint_reissue_witness_unconsumed_inputs(
                MintReissueWitnessUnconsumedInputsOverrides::default(),
            ),
        )),
        FirstFinderValidatedUnconsumedInputsParams::SelfGrantWrapCoins(Box::new(
            build_self_grant_wrap_coins_unconsumed_inputs(
                SelfGrantWrapCoinsUnconsumedInputsOverrides::default(),
            ),
        )),
        FirstFinderValidatedUnconsumedInputsParams::PieceGroupKeys {
            piece_group_keys: build_non_empty_recovered_piece_group_keys(
                NonEmptyRecoveredPieceGroupKeysOverrides::default(),
            ),
            encapsulated_keys: BoundedRecoveredEncapsulatedKeys::empty(),
            signed_intents: BoundedRecoveredSignedIntents::empty(),
        },
        FirstFinderValidatedUnconsumedInputsParams::EncapsulatedKeys {
            encapsulated_keys: build_non_empty_recovered_encapsulated_keys(
                NonEmptyRecoveredEncapsulatedKeysOverrides::default(),
            ),
            signed_intents: BoundedRecoveredSignedIntents::empty(),
        },
        FirstFinderValidatedUnconsumedInputsParams::SignedIntents {
            signed_intents: build_non_empty_recovered_signed_intents(
                NonEmptyRecoveredSignedIntentsOverrides::default(),
            ),
        },
    ];

    let default_iv_params = build_first_finder_stage_unconsumed_inputs_constructor_params(
        FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
            deployment_id_allocation: Some(None),
            payload_cipher_iv: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..FirstFinderStageUnconsumedInputsConstructorParamsOverrides::default()
        },
    );
    let copy_iv_params = FirstFinderValidatedUnconsumedInputsParams::PayloadCipherIv(Box::new(
        build_payload_cipher_iv_unconsumed_inputs(
            PayloadCipherIvUnconsumedInputsOverrides::default(),
        ),
    ));
    let expected_default_parts = build_first_finder_stage_unconsumed_inputs_parts(
        FirstFinderStageUnconsumedInputsPartsOverrides::default(),
    );
    let built_summary = build_first_finder_stage_unconsumed_inputs_summary(
        FirstFinderStageUnconsumedInputsSummaryOverrides::default(),
    );

    // Act
    let all_arms: Vec<FirstFinderStageUnconsumedInputs> = all_arm_params
        .into_iter()
        .map(FirstFinderStageUnconsumedInputs::from_validated)
        .collect();
    let full_summary = full_bundle.summary();
    let full_count = full_bundle.total_count();
    let debug_text = format!("{full_bundle:?}");
    let display_text = format!("{full_bundle}");
    let parts = full_bundle.into_parts();
    let arm_counts: Vec<usize> = all_arms.iter().map(|b| b.total_count()).collect();
    let default_alloc_parts = all_arms
        .into_iter()
        .next()
        .expect("eight validated arms include DeploymentIdAllocation")
        .into_parts();
    let built_summary_count = built_summary.total_count();
    let default_iv_bundle = FirstFinderStageUnconsumedInputs::try_new(default_iv_params)
        .expect("single IV constructs valid bundle");
    let copy_iv_bundle = FirstFinderStageUnconsumedInputs::from_validated(copy_iv_params);

    // Assert
    assert_eq!(arm_counts, vec![1, 1, 1, 1, 1, 1, 1, 1]);
    assert_eq!(default_alloc_parts, expected_default_parts);
    assert_eq!(default_iv_bundle, copy_iv_bundle);
    assert_eq!(full_count, 11);
    assert_eq!(full_summary.total_count(), 11);
    assert_eq!(
        full_summary.deployment_id_allocation,
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(full_summary.payload_cipher_iv, Some(iv_form));
    assert_eq!(
        full_summary.issuance_secret,
        Some(IssuanceSecretFormDescriptor::C12MpCat5Asset)
    );
    assert_eq!(
        full_summary.mint_reissue_witness,
        Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)
    );
    assert_eq!(
        full_summary.self_grant_wrap_coins,
        Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)
    );
    assert_eq!(
        full_summary.piece_group_keys,
        vec![
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        ]
    );
    assert_eq!(
        full_summary.encapsulated_keys,
        vec![
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        ]
    );
    assert_eq!(
        full_summary.signed_intents,
        vec![
            SignedIntentFormDescriptor::EvmEip712,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ]
    );
    assert!(!debug_text.contains("FF_UNCONSUMED_SECRET_MARKER_9988"));
    assert!(!display_text.contains("FF_UNCONSUMED_SECRET_MARKER_9988"));
    assert!(parts.deployment_id_allocation.is_some());
    assert!(parts.payload_cipher_iv.is_some());
    assert!(parts.issuance_secret.is_some());
    assert!(parts.mint_reissue_witness.is_some());
    assert!(parts.self_grant_wrap_coins.is_some());
    assert_eq!(parts.piece_group_keys.len(), 2);
    assert_eq!(parts.encapsulated_keys.len(), 2);
    assert_eq!(parts.signed_intents.len(), 2);
    assert_eq!(built_summary_count, 1);
} // unconsumed_inputs_from_validated_and_summary_preserve_all_eight_slots_secret_free
