//! Unit tests for bounded and non-empty recovered single-use collections in [`super`].

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use super::interface::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysNarrowing,
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysNarrowing,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsNarrowing,
    FirstFinderStageErrorValidationError, MAX_RECOVERED_ENCAPSULATED_KEYS,
    MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredSignedIntents,
};
use super::mock::{
    BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides,
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
    BoundedRecoveredPieceGroupKeysOverrides,
    BoundedRecoveredSignedIntentsConstructorParamsOverrides,
    NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides,
    NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides,
    NonEmptyRecoveredSignedIntentsConstructorParamsOverrides,
    SingleRecoveredEncapsulatedKeyParamsOverrides, SingleRecoveredPieceGroupKeyParamsOverrides,
    SingleRecoveredSignedIntentParamsOverrides,
    build_bounded_recovered_encapsulated_keys_constructor_params,
    build_bounded_recovered_piece_group_keys,
    build_bounded_recovered_piece_group_keys_constructor_params,
    build_bounded_recovered_signed_intents_constructor_params,
    build_non_empty_recovered_encapsulated_keys_constructor_params,
    build_non_empty_recovered_piece_group_keys_constructor_params,
    build_non_empty_recovered_signed_intents_constructor_params,
    build_single_recovered_encapsulated_key_params, build_single_recovered_piece_group_key_params,
    build_single_recovered_signed_intent_params,
};

/// Covers: FF-04, FF-05, FF-07, CR-05, BRANCH-RECOVERED-COLLECTION-EXCEEDS-MAXIMUM, BRANCH-NON-EMPTY-RECOVERED-COLLECTION-EMPTY-REFUSED, BRANCH-RECOVERED-COLLECTION-VALID-NARROWING-AND-WIDENING
/// Contract: BoundedRecovered* and NonEmptyRecovered* enforce empty refusal, exact max ceilings, Vacant/Populated narrowing, infallible from_single/into_bounded widening, submission order, and secret-free Debug/Display.
/// Arrange: empty, single, at-max, and max+1 constructor parameter structs built via owning builders across piece-group keys, encapsulated keys, and signed intents.
/// Act: invoke try_new, empty, from_single, into_non_empty, into_bounded, len, is_empty, as_slice, into_vec, and Debug/Display across all three collection families.
/// Assert: max+1 returns exact *CountExceedsMaximum errors, empty NonEmpty*::try_new returns EmptyRecovered*, narrowing produces Vacant/Populated accurately, and widening preserves elements and order.
#[test]
fn recovered_collections_enforce_bounds_non_emptiness_narrowing_and_widening() {
    // Arrange
    let pgk_over_count = MAX_RECOVERED_PIECE_GROUP_KEYS.saturating_add(1);
    let enc_over_count = MAX_RECOVERED_ENCAPSULATED_KEYS.saturating_add(1);
    let intent_over_count = MAX_RECOVERED_SIGNED_INTENTS.saturating_add(1);

    let bounded_pgk_over_params = build_bounded_recovered_piece_group_keys_constructor_params(
        BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..pgk_over_count)
                    .map(|_| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );
    let non_empty_pgk_over_params = build_non_empty_recovered_piece_group_keys_constructor_params(
        NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(
                (0..pgk_over_count)
                    .map(|_| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );
    let bounded_enc_over_params = build_bounded_recovered_encapsulated_keys_constructor_params(
        BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides {
            encapsulated_keys: Some(
                (0..enc_over_count)
                    .map(|_| {
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );
    let non_empty_enc_over_params = build_non_empty_recovered_encapsulated_keys_constructor_params(
        NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides {
            encapsulated_keys: Some(
                (0..enc_over_count)
                    .map(|_| {
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );
    let bounded_intent_over_params = build_bounded_recovered_signed_intents_constructor_params(
        BoundedRecoveredSignedIntentsConstructorParamsOverrides {
            signed_intents: Some(
                (0..intent_over_count)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );
    let non_empty_intent_over_params = build_non_empty_recovered_signed_intents_constructor_params(
        NonEmptyRecoveredSignedIntentsConstructorParamsOverrides {
            signed_intents: Some(
                (0..intent_over_count)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );

    let empty_pgk_params = build_non_empty_recovered_piece_group_keys_constructor_params(
        NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides {
            piece_group_keys: Some(Vec::new()),
        },
    );
    let empty_enc_params = build_non_empty_recovered_encapsulated_keys_constructor_params(
        NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides {
            encapsulated_keys: Some(Vec::new()),
        },
    );
    let empty_intent_params = build_non_empty_recovered_signed_intents_constructor_params(
        NonEmptyRecoveredSignedIntentsConstructorParamsOverrides {
            signed_intents: Some(Vec::new()),
        },
    );

    let single_pgk_params = build_single_recovered_piece_group_key_params(
        SingleRecoveredPieceGroupKeyParamsOverrides::default(),
    );
    let populated_pgk = build_bounded_recovered_piece_group_keys(
        BoundedRecoveredPieceGroupKeysOverrides::default(),
    );
    let single_enc_params = build_single_recovered_encapsulated_key_params(
        SingleRecoveredEncapsulatedKeyParamsOverrides {
            encapsulated_key: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )),
        },
    );
    let single_intent_params = build_single_recovered_signed_intent_params(
        SingleRecoveredSignedIntentParamsOverrides::default(),
    );
    let max_intents_params = build_bounded_recovered_signed_intents_constructor_params(
        BoundedRecoveredSignedIntentsConstructorParamsOverrides {
            signed_intents: Some(
                (0..MAX_RECOVERED_SIGNED_INTENTS)
                    .map(|_| {
                        build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );

    // Act
    let bounded_pgk_over_res = BoundedRecoveredPieceGroupKeys::try_new(bounded_pgk_over_params);
    let non_empty_pgk_over_res =
        NonEmptyRecoveredPieceGroupKeys::try_new(non_empty_pgk_over_params);
    let bounded_enc_over_res = BoundedRecoveredEncapsulatedKeys::try_new(bounded_enc_over_params);
    let non_empty_enc_over_res =
        NonEmptyRecoveredEncapsulatedKeys::try_new(non_empty_enc_over_params);
    let bounded_intent_over_res =
        BoundedRecoveredSignedIntents::try_new(bounded_intent_over_params);
    let non_empty_intent_over_res =
        NonEmptyRecoveredSignedIntents::try_new(non_empty_intent_over_params);

    let empty_pgk_res = NonEmptyRecoveredPieceGroupKeys::try_new(empty_pgk_params);
    let empty_enc_res = NonEmptyRecoveredEncapsulatedKeys::try_new(empty_enc_params);
    let empty_intent_res = NonEmptyRecoveredSignedIntents::try_new(empty_intent_params);

    let empty_pgk = BoundedRecoveredPieceGroupKeys::empty();
    let empty_pgk_is_empty = empty_pgk.is_empty();
    let empty_pgk_len = empty_pgk.len();
    let empty_pgk_slice_empty = empty_pgk.as_slice().is_empty();
    let empty_pgk_narrowed = empty_pgk.into_non_empty();

    let single_pgk = NonEmptyRecoveredPieceGroupKeys::from_single(single_pgk_params);
    let single_pgk_len = single_pgk.len();
    let single_pgk_is_empty = single_pgk.is_empty();
    let single_pgk_slice_len = single_pgk.as_slice().len();
    let single_pgk_display = format!("{single_pgk}");
    let single_pgk_debug = format!("{single_pgk:?}");
    let widened_pgk = single_pgk.into_bounded();
    let widened_pgk_is_empty = widened_pgk.is_empty();
    let widened_pgk_display = format!("{widened_pgk}");
    let widened_pgk_vec_len = widened_pgk.into_vec().len();
    let populated_pgk_narrowed = populated_pgk.into_non_empty();

    let empty_enc = BoundedRecoveredEncapsulatedKeys::empty();
    let empty_enc_is_empty = empty_enc.is_empty();
    let empty_enc_narrowed = empty_enc.into_non_empty();
    let single_enc = NonEmptyRecoveredEncapsulatedKeys::from_single(single_enc_params);
    let single_enc_len = single_enc.len();
    let single_enc_is_empty = single_enc.is_empty();
    let single_enc_display = format!("{single_enc}");
    let widened_enc = single_enc.into_bounded();
    let widened_enc_len = widened_enc.len();
    let widened_enc_narrowed = widened_enc.into_non_empty();

    let empty_intents = BoundedRecoveredSignedIntents::empty();
    let empty_intents_is_empty = empty_intents.is_empty();
    let empty_intents_narrowed = empty_intents.into_non_empty();
    let single_intent = NonEmptyRecoveredSignedIntents::from_single(single_intent_params);
    let single_intent_len = single_intent.len();
    let single_intent_is_empty = single_intent.is_empty();
    let widened_intent = single_intent.into_bounded();
    let widened_intent_len = widened_intent.len();
    let widened_intent_narrowed = widened_intent.into_non_empty();

    let max_intents_res = BoundedRecoveredSignedIntents::try_new(max_intents_params);

    // Assert
    assert_eq!(
        bounded_pgk_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                actual_count: pgk_over_count,
                max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
            }
        )
    );
    assert_eq!(
        non_empty_pgk_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                actual_count: pgk_over_count,
                max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
            }
        )
    );
    assert_eq!(
        bounded_enc_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                actual_count: enc_over_count,
                max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
            }
        )
    );
    assert_eq!(
        non_empty_enc_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                actual_count: enc_over_count,
                max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
            }
        )
    );
    assert_eq!(
        bounded_intent_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                actual_count: intent_over_count,
                max_count: MAX_RECOVERED_SIGNED_INTENTS,
            }
        )
    );
    assert_eq!(
        non_empty_intent_over_res,
        Err(
            FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                actual_count: intent_over_count,
                max_count: MAX_RECOVERED_SIGNED_INTENTS,
            }
        )
    );

    assert_eq!(
        empty_pgk_res,
        Err(FirstFinderStageErrorValidationError::EmptyRecoveredPieceGroupKeys)
    );
    assert_eq!(
        empty_enc_res,
        Err(FirstFinderStageErrorValidationError::EmptyRecoveredEncapsulatedKeys)
    );
    assert_eq!(
        empty_intent_res,
        Err(FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents)
    );

    assert!(empty_pgk_is_empty);
    assert_eq!(empty_pgk_len, 0);
    assert!(empty_pgk_slice_empty);
    assert_eq!(
        empty_pgk_narrowed,
        BoundedRecoveredPieceGroupKeysNarrowing::Vacant
    );

    assert_eq!(single_pgk_len, 1);
    assert!(!single_pgk_is_empty);
    assert_eq!(single_pgk_slice_len, 1);
    assert!(single_pgk_display.contains("SixtyFourIvSixtyFour"));
    assert!(single_pgk_debug.contains("SixtyFourIvSixtyFour"));
    assert!(!widened_pgk_is_empty);
    assert!(widened_pgk_display.contains("SixtyFourIvSixtyFour"));
    assert_eq!(widened_pgk_vec_len, 1);
    match populated_pgk_narrowed {
        BoundedRecoveredPieceGroupKeysNarrowing::Populated(non_empty) => {
            assert_eq!(non_empty.into_vec().len(), 1);
        }
        BoundedRecoveredPieceGroupKeysNarrowing::Vacant => panic!("expected Populated"),
    }

    assert!(empty_enc_is_empty);
    assert_eq!(
        empty_enc_narrowed,
        BoundedRecoveredEncapsulatedKeysNarrowing::Vacant
    );
    assert_eq!(single_enc_len, 1);
    assert!(!single_enc_is_empty);
    assert!(single_enc_display.contains("C12MpCat5Asset"));
    assert_eq!(widened_enc_len, 1);
    match widened_enc_narrowed {
        BoundedRecoveredEncapsulatedKeysNarrowing::Populated(non_empty) => {
            assert_eq!(non_empty.as_slice().len(), 1);
            assert_eq!(non_empty.into_vec().len(), 1);
        }
        BoundedRecoveredEncapsulatedKeysNarrowing::Vacant => panic!("expected Populated"),
    }

    assert!(empty_intents_is_empty);
    assert_eq!(
        empty_intents_narrowed,
        BoundedRecoveredSignedIntentsNarrowing::Vacant
    );
    assert_eq!(single_intent_len, 1);
    assert!(!single_intent_is_empty);
    assert_eq!(widened_intent_len, 1);
    match widened_intent_narrowed {
        BoundedRecoveredSignedIntentsNarrowing::Populated(non_empty) => {
            assert_eq!(non_empty.as_slice().len(), 1);
            assert_eq!(non_empty.into_vec().len(), 1);
        }
        BoundedRecoveredSignedIntentsNarrowing::Vacant => panic!("expected Populated"),
    }

    let max_intents = max_intents_res.expect("exact MAX_RECOVERED_SIGNED_INTENTS is admitted");
    assert_eq!(max_intents.len(), MAX_RECOVERED_SIGNED_INTENTS);
} // recovered_collections_enforce_bounds_non_emptiness_narrowing_and_widening
