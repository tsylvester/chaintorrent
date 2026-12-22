//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for slot-form mismatches, key-payload mismatches, and recovered single-use collections in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    FirstFinderStageInputForm, FirstFinderStageOutputForm, ForegroundIngestInputFormOverrides,
    build_foreground_ingest_input_form,
};

use super::interface::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysConstructorParams,
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsConstructorParams,
    FirstFinderKeyPayloadComparisonParams, FirstFinderKeyPayloadMismatch,
    FirstFinderKeyPayloadMismatchConstructorParams, FirstFinderReceiptFormMismatch,
    FirstFinderReceiptFormMismatchConstructorParams, FirstFinderStageSlotForm,
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredEncapsulatedKeysConstructorParams,
    NonEmptyRecoveredPieceGroupKeys, NonEmptyRecoveredPieceGroupKeysConstructorParams,
    NonEmptyRecoveredSignedIntents, NonEmptyRecoveredSignedIntentsConstructorParams,
    SingleRecoveredEncapsulatedKeyParams, SingleRecoveredPieceGroupKeyParams,
    SingleRecoveredSignedIntentParams,
};

const DEFAULT_EXPECTED_FINGERPRINT_BYTE: u8 = 0x31;
const DEFAULT_ACTUAL_FINGERPRINT_BYTE: u8 = 0x42;

fn default_expected_slot_form() -> FirstFinderStageSlotForm {
    FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::ForegroundIngest(
        build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides::default()),
    ))
}

fn default_actual_slot_form() -> FirstFinderStageSlotForm {
    FirstFinderStageSlotForm::Output(FirstFinderStageOutputForm::ForegroundCasServed {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
    })
}

fn default_expected_fingerprint() -> InputFingerprint {
    build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([DEFAULT_EXPECTED_FINGERPRINT_BYTE; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    })
}

fn default_actual_fingerprint() -> InputFingerprint {
    build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([DEFAULT_ACTUAL_FINGERPRINT_BYTE; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    })
}

/// Optional field overrides for [`build_first_finder_receipt_form_mismatch_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderReceiptFormMismatchConstructorParamsOverrides {
    /// Optional replacement expected closed slot form descriptor.
    pub expected_form: Option<FirstFinderStageSlotForm>,
    /// Optional replacement actual closed slot form descriptor.
    pub actual_form: Option<FirstFinderStageSlotForm>,
}

/// Optional field overrides for [`build_first_finder_receipt_form_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderReceiptFormMismatchOverrides {
    /// Optional replacement expected closed slot form descriptor.
    pub expected_form: Option<FirstFinderStageSlotForm>,
    /// Optional replacement actual closed slot form descriptor.
    pub actual_form: Option<FirstFinderStageSlotForm>,
}

/// Builds valid [`FirstFinderReceiptFormMismatchConstructorParams`] with distinct default forms.
#[must_use]
pub fn build_first_finder_receipt_form_mismatch_constructor_params(
    overrides: FirstFinderReceiptFormMismatchConstructorParamsOverrides,
) -> FirstFinderReceiptFormMismatchConstructorParams {
    FirstFinderReceiptFormMismatchConstructorParams {
        expected_form: overrides
            .expected_form
            .unwrap_or_else(default_expected_slot_form),
        actual_form: overrides
            .actual_form
            .unwrap_or_else(default_actual_slot_form),
    }
}

/// Builds a real validated [`FirstFinderReceiptFormMismatch`] via [`FirstFinderReceiptFormMismatch::try_new`].
#[must_use]
pub fn build_first_finder_receipt_form_mismatch(
    overrides: FirstFinderReceiptFormMismatchOverrides,
) -> FirstFinderReceiptFormMismatch {
    FirstFinderReceiptFormMismatch::try_new(
        build_first_finder_receipt_form_mismatch_constructor_params(
            FirstFinderReceiptFormMismatchConstructorParamsOverrides {
                expected_form: overrides.expected_form,
                actual_form: overrides.actual_form,
            },
        ),
    )
    .expect("built FirstFinderReceiptFormMismatchConstructorParams hold distinct slot forms")
}

/// Optional field overrides for [`build_first_finder_key_payload_comparison_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderKeyPayloadComparisonParamsOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement expected input fingerprint.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional replacement actual input fingerprint.
    pub actual_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`FirstFinderKeyPayloadComparisonParams`] with distinct default fingerprints.
#[must_use]
pub fn build_first_finder_key_payload_comparison_params(
    overrides: FirstFinderKeyPayloadComparisonParamsOverrides,
) -> FirstFinderKeyPayloadComparisonParams {
    FirstFinderKeyPayloadComparisonParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        expected_fingerprint: overrides
            .expected_fingerprint
            .unwrap_or_else(default_expected_fingerprint),
        actual_fingerprint: overrides
            .actual_fingerprint
            .unwrap_or_else(default_actual_fingerprint),
    }
}

/// Optional field overrides for [`build_first_finder_key_payload_mismatch_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderKeyPayloadMismatchConstructorParamsOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement expected input fingerprint.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional replacement actual input fingerprint.
    pub actual_fingerprint: Option<InputFingerprint>,
}

/// Optional field overrides for [`build_first_finder_key_payload_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderKeyPayloadMismatchOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement expected input fingerprint.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional replacement actual input fingerprint.
    pub actual_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`FirstFinderKeyPayloadMismatchConstructorParams`] with distinct default fingerprints.
#[must_use]
pub fn build_first_finder_key_payload_mismatch_constructor_params(
    overrides: FirstFinderKeyPayloadMismatchConstructorParamsOverrides,
) -> FirstFinderKeyPayloadMismatchConstructorParams {
    FirstFinderKeyPayloadMismatchConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        expected_fingerprint: overrides
            .expected_fingerprint
            .unwrap_or_else(default_expected_fingerprint),
        actual_fingerprint: overrides
            .actual_fingerprint
            .unwrap_or_else(default_actual_fingerprint),
    }
}

/// Builds a real validated [`FirstFinderKeyPayloadMismatch`] via [`FirstFinderKeyPayloadMismatch::try_new`].
#[must_use]
pub fn build_first_finder_key_payload_mismatch(
    overrides: FirstFinderKeyPayloadMismatchOverrides,
) -> FirstFinderKeyPayloadMismatch {
    FirstFinderKeyPayloadMismatch::try_new(
        build_first_finder_key_payload_mismatch_constructor_params(
            FirstFinderKeyPayloadMismatchConstructorParamsOverrides {
                idempotency_key: overrides.idempotency_key,
                expected_fingerprint: overrides.expected_fingerprint,
                actual_fingerprint: overrides.actual_fingerprint,
            },
        ),
    )
    .expect("built FirstFinderKeyPayloadMismatchConstructorParams hold distinct fingerprints")
}

/// Optional field overrides for [`build_bounded_recovered_piece_group_keys_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
    /// Optional replacement vector of move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
}

/// Optional field overrides for [`build_bounded_recovered_piece_group_keys`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredPieceGroupKeysOverrides {
    /// Optional replacement vector of move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
}

/// Builds valid [`BoundedRecoveredPieceGroupKeysConstructorParams`] defaulting to one piece-group key.
#[must_use]
pub fn build_bounded_recovered_piece_group_keys_constructor_params(
    overrides: BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
) -> BoundedRecoveredPieceGroupKeysConstructorParams {
    BoundedRecoveredPieceGroupKeysConstructorParams {
        piece_group_keys: overrides.piece_group_keys.unwrap_or_else(|| {
            vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds a real validated [`BoundedRecoveredPieceGroupKeys`] via [`BoundedRecoveredPieceGroupKeys::try_new`].
#[must_use]
pub fn build_bounded_recovered_piece_group_keys(
    overrides: BoundedRecoveredPieceGroupKeysOverrides,
) -> BoundedRecoveredPieceGroupKeys {
    BoundedRecoveredPieceGroupKeys::try_new(
        build_bounded_recovered_piece_group_keys_constructor_params(
            BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
                piece_group_keys: overrides.piece_group_keys,
            },
        ),
    )
    .expect("built BoundedRecoveredPieceGroupKeysConstructorParams satisfy max count bound")
}

/// Optional field overrides for [`build_non_empty_recovered_piece_group_keys_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides {
    /// Optional replacement non-empty vector of move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
}

/// Optional field overrides for [`build_non_empty_recovered_piece_group_keys`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredPieceGroupKeysOverrides {
    /// Optional replacement non-empty vector of move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
}

/// Optional field overrides for [`build_single_recovered_piece_group_key_params`].
#[derive(Default, PartialEq, Eq)]
pub struct SingleRecoveredPieceGroupKeyParamsOverrides {
    /// Optional replacement single move-only piece-group key.
    pub piece_group_key: Option<SingleUsePieceGroupKeyProduct>,
}

/// Builds valid [`NonEmptyRecoveredPieceGroupKeysConstructorParams`] defaulting to one piece-group key.
#[must_use]
pub fn build_non_empty_recovered_piece_group_keys_constructor_params(
    overrides: NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides,
) -> NonEmptyRecoveredPieceGroupKeysConstructorParams {
    NonEmptyRecoveredPieceGroupKeysConstructorParams {
        piece_group_keys: overrides.piece_group_keys.unwrap_or_else(|| {
            vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds valid [`SingleRecoveredPieceGroupKeyParams`].
#[must_use]
pub fn build_single_recovered_piece_group_key_params(
    overrides: SingleRecoveredPieceGroupKeyParamsOverrides,
) -> SingleRecoveredPieceGroupKeyParams {
    SingleRecoveredPieceGroupKeyParams {
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real validated [`NonEmptyRecoveredPieceGroupKeys`] via [`NonEmptyRecoveredPieceGroupKeys::try_new`].
#[must_use]
pub fn build_non_empty_recovered_piece_group_keys(
    overrides: NonEmptyRecoveredPieceGroupKeysOverrides,
) -> NonEmptyRecoveredPieceGroupKeys {
    NonEmptyRecoveredPieceGroupKeys::try_new(
        build_non_empty_recovered_piece_group_keys_constructor_params(
            NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides {
                piece_group_keys: overrides.piece_group_keys,
            },
        ),
    )
    .expect("built NonEmptyRecoveredPieceGroupKeysConstructorParams satisfy non-empty max bound")
}

/// Optional field overrides for [`build_bounded_recovered_encapsulated_keys_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides {
    /// Optional replacement vector of move-only encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
}

/// Optional field overrides for [`build_bounded_recovered_encapsulated_keys`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredEncapsulatedKeysOverrides {
    /// Optional replacement vector of move-only encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
}

/// Builds valid [`BoundedRecoveredEncapsulatedKeysConstructorParams`] defaulting to one encapsulated key.
#[must_use]
pub fn build_bounded_recovered_encapsulated_keys_constructor_params(
    overrides: BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides,
) -> BoundedRecoveredEncapsulatedKeysConstructorParams {
    BoundedRecoveredEncapsulatedKeysConstructorParams {
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_else(|| {
            vec![build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds a real validated [`BoundedRecoveredEncapsulatedKeys`] via [`BoundedRecoveredEncapsulatedKeys::try_new`].
#[must_use]
pub fn build_bounded_recovered_encapsulated_keys(
    overrides: BoundedRecoveredEncapsulatedKeysOverrides,
) -> BoundedRecoveredEncapsulatedKeys {
    BoundedRecoveredEncapsulatedKeys::try_new(
        build_bounded_recovered_encapsulated_keys_constructor_params(
            BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides {
                encapsulated_keys: overrides.encapsulated_keys,
            },
        ),
    )
    .expect("built BoundedRecoveredEncapsulatedKeysConstructorParams satisfy max count bound")
}

/// Optional field overrides for [`build_non_empty_recovered_encapsulated_keys_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides {
    /// Optional replacement non-empty vector of move-only encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
}

/// Optional field overrides for [`build_non_empty_recovered_encapsulated_keys`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredEncapsulatedKeysOverrides {
    /// Optional replacement non-empty vector of move-only encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
}

/// Optional field overrides for [`build_single_recovered_encapsulated_key_params`].
#[derive(Default, PartialEq, Eq)]
pub struct SingleRecoveredEncapsulatedKeyParamsOverrides {
    /// Optional replacement single move-only encapsulated key.
    pub encapsulated_key: Option<SingleUseEncapsulatedKeyProduct>,
}

/// Builds valid [`NonEmptyRecoveredEncapsulatedKeysConstructorParams`] defaulting to one encapsulated key.
#[must_use]
pub fn build_non_empty_recovered_encapsulated_keys_constructor_params(
    overrides: NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides,
) -> NonEmptyRecoveredEncapsulatedKeysConstructorParams {
    NonEmptyRecoveredEncapsulatedKeysConstructorParams {
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_else(|| {
            vec![build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds valid [`SingleRecoveredEncapsulatedKeyParams`].
#[must_use]
pub fn build_single_recovered_encapsulated_key_params(
    overrides: SingleRecoveredEncapsulatedKeyParamsOverrides,
) -> SingleRecoveredEncapsulatedKeyParams {
    SingleRecoveredEncapsulatedKeyParams {
        encapsulated_key: overrides.encapsulated_key.unwrap_or_else(|| {
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real validated [`NonEmptyRecoveredEncapsulatedKeys`] via [`NonEmptyRecoveredEncapsulatedKeys::try_new`].
#[must_use]
pub fn build_non_empty_recovered_encapsulated_keys(
    overrides: NonEmptyRecoveredEncapsulatedKeysOverrides,
) -> NonEmptyRecoveredEncapsulatedKeys {
    NonEmptyRecoveredEncapsulatedKeys::try_new(
        build_non_empty_recovered_encapsulated_keys_constructor_params(
            NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides {
                encapsulated_keys: overrides.encapsulated_keys,
            },
        ),
    )
    .expect("built NonEmptyRecoveredEncapsulatedKeysConstructorParams satisfy non-empty max bound")
}

/// Optional field overrides for [`build_bounded_recovered_signed_intents_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredSignedIntentsConstructorParamsOverrides {
    /// Optional replacement vector of move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Optional field overrides for [`build_bounded_recovered_signed_intents`].
#[derive(Default, PartialEq, Eq)]
pub struct BoundedRecoveredSignedIntentsOverrides {
    /// Optional replacement vector of move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Builds valid [`BoundedRecoveredSignedIntentsConstructorParams`] defaulting to one signed intent.
#[must_use]
pub fn build_bounded_recovered_signed_intents_constructor_params(
    overrides: BoundedRecoveredSignedIntentsConstructorParamsOverrides,
) -> BoundedRecoveredSignedIntentsConstructorParams {
    BoundedRecoveredSignedIntentsConstructorParams {
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds a real validated [`BoundedRecoveredSignedIntents`] via [`BoundedRecoveredSignedIntents::try_new`].
#[must_use]
pub fn build_bounded_recovered_signed_intents(
    overrides: BoundedRecoveredSignedIntentsOverrides,
) -> BoundedRecoveredSignedIntents {
    BoundedRecoveredSignedIntents::try_new(
        build_bounded_recovered_signed_intents_constructor_params(
            BoundedRecoveredSignedIntentsConstructorParamsOverrides {
                signed_intents: overrides.signed_intents,
            },
        ),
    )
    .expect("built BoundedRecoveredSignedIntentsConstructorParams satisfy max count bound")
}

/// Optional field overrides for [`build_non_empty_recovered_signed_intents_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredSignedIntentsConstructorParamsOverrides {
    /// Optional replacement non-empty vector of move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Optional field overrides for [`build_non_empty_recovered_signed_intents`].
#[derive(Default, PartialEq, Eq)]
pub struct NonEmptyRecoveredSignedIntentsOverrides {
    /// Optional replacement non-empty vector of move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Optional field overrides for [`build_single_recovered_signed_intent_params`].
#[derive(Default, PartialEq, Eq)]
pub struct SingleRecoveredSignedIntentParamsOverrides {
    /// Optional replacement single move-only signed intent.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds valid [`NonEmptyRecoveredSignedIntentsConstructorParams`] defaulting to one signed intent.
#[must_use]
pub fn build_non_empty_recovered_signed_intents_constructor_params(
    overrides: NonEmptyRecoveredSignedIntentsConstructorParamsOverrides,
) -> NonEmptyRecoveredSignedIntentsConstructorParams {
    NonEmptyRecoveredSignedIntentsConstructorParams {
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds valid [`SingleRecoveredSignedIntentParams`].
#[must_use]
pub fn build_single_recovered_signed_intent_params(
    overrides: SingleRecoveredSignedIntentParamsOverrides,
) -> SingleRecoveredSignedIntentParams {
    SingleRecoveredSignedIntentParams {
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated [`NonEmptyRecoveredSignedIntents`] via [`NonEmptyRecoveredSignedIntents::try_new`].
#[must_use]
pub fn build_non_empty_recovered_signed_intents(
    overrides: NonEmptyRecoveredSignedIntentsOverrides,
) -> NonEmptyRecoveredSignedIntents {
    NonEmptyRecoveredSignedIntents::try_new(
        build_non_empty_recovered_signed_intents_constructor_params(
            NonEmptyRecoveredSignedIntentsConstructorParamsOverrides {
                signed_intents: overrides.signed_intents,
            },
        ),
    )
    .expect("built NonEmptyRecoveredSignedIntentsConstructorParams satisfy non-empty max bound")
}
