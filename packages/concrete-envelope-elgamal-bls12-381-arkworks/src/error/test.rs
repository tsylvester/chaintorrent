//! Unit tests for closed error-kind and refusal-kind canonical spellings, derived ordering, [`ElgamalBls12_381RefusalDetail`] projections and secret-free `Display`, and thread-safety/size invariants in [`super`].

use std::collections::BTreeSet;
use std::mem::size_of;

use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOutputSlot};

use super::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381ArkworksErrorParts,
    ElgamalBls12_381ErrorKind, ElgamalBls12_381RefusalDetail, ElgamalBls12_381RefusalKind,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const _: () = {
    assert!(size_of::<ElgamalBls12_381ArkworksError>() < 128);
    assert!(size_of::<ElgamalBls12_381ArkworksError>() == size_of::<usize>());
};

/// Covers: CR-04, BRANCH-ERROR-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: ElgamalBls12_381ErrorKind::ALL enumerates all five variants in strictly ascending Ord order with distinct lowercase snake-case spellings and thread-safety bounds across all error types.
/// Arrange: ElgamalBls12_381ErrorKind::ALL and a BTreeSet collected in reverse declaration order.
/// Act: project canonical spellings via name(), collect reversed ALL into BTreeSet, verify distinctness, and check Send + Sync + 'static across all owned error types.
/// Assert: all five spellings match canonical literals, all spellings are distinct, ALL is strictly ascending, BTreeSet iteration reproduces ALL, and every owned error type satisfies Send + Sync + 'static.
#[test]
fn error_kind_spellings_and_closed_set_order_are_canonical() {
    // Arrange
    let all = ElgamalBls12_381ErrorKind::ALL;

    // Act
    let spellings = all.map(ElgamalBls12_381ErrorKind::name);
    let distinct_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    let ordered: Vec<ElgamalBls12_381ErrorKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<ElgamalBls12_381ErrorKind>>()
        .into_iter()
        .collect();
    assert_send_sync_static::<ElgamalBls12_381ErrorKind>();
    assert_send_sync_static::<ElgamalBls12_381RefusalKind>();
    assert_send_sync_static::<ElgamalBls12_381RefusalDetail>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksErrorCause>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksErrorConstructorParams>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksErrorParts>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksError>();

    // Assert
    assert_eq!(
        spellings,
        [
            "entropy",
            "entropy_declaration",
            "hashing",
            "hashing_declaration",
            "concrete_refusal",
        ]
    );
    assert_eq!(distinct_spellings.len(), all.len());
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered, all);
} // error_kind_spellings_and_closed_set_order_are_canonical

/// Covers: CR-04, BRANCH-REFUSAL-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: ElgamalBls12_381RefusalKind::ALL enumerates all twelve variants in strictly ascending derived Ord order with distinct lowercase snake-case spellings.
/// Arrange: ElgamalBls12_381RefusalKind::ALL and a BTreeSet collected in reverse declaration order.
/// Act: project canonical spellings via name(), verify distinctness, and collect reversed ALL into a BTreeSet.
/// Assert: all twelve spellings match canonical snake-case literals with zero duplicates, ALL is strictly ascending, and BTreeSet iteration reproduces ALL.
#[test]
fn refusal_kind_spellings_and_closed_set_order_are_canonical() {
    // Arrange
    let all = ElgamalBls12_381RefusalKind::ALL;

    // Act
    let spellings = all.map(ElgamalBls12_381RefusalKind::name);
    let distinct_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    let ordered: Vec<ElgamalBls12_381RefusalKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<ElgamalBls12_381RefusalKind>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        spellings,
        [
            "input_receipt_decode",
            "output_product_encode",
            "seed_width_out_of_bounds",
            "degenerate_key_material",
            "malformed_group_element",
            "identity_group_element",
            "invalid_schnorr_pop",
            "degenerate_wrap_coins",
            "trivial_target_element",
            "key_pair_mismatch",
            "malformed_ciphertext",
            "hash_to_scalar_failed",
        ]
    );
    assert_eq!(distinct_spellings.len(), all.len());
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered, all);
} // refusal_kind_spellings_and_closed_set_order_are_canonical

/// Covers: CR-04, BRANCH-CLOSED-SET-ORDER
/// Contract: ElgamalBls12_381RefusalDetail orders deterministically by declared variant discriminant and then carried field order.
/// Arrange: ordered representative ElgamalBls12_381RefusalDetail values spanning all twelve variants plus field-level ties within InputReceiptDecode, OutputProductEncode, and SeedWidthOutOfBounds.
/// Act: collect the reversed sequence into a BTreeSet and inspect pairwise Ord comparisons.
/// Assert: the sequence is strictly ascending under Ord and collecting its reverse into BTreeSet reproduces the exact sequence.
#[test]
fn refusal_detail_orders_deterministically_by_variant_and_fields() {
    // Arrange
    let expected = [
        ElgamalBls12_381RefusalDetail::InputReceiptDecode {
            slot: EnvelopeInputSlot::KeyGenerationSeed,
        },
        ElgamalBls12_381RefusalDetail::InputReceiptDecode {
            slot: EnvelopeInputSlot::WrappedEnvelope,
        },
        ElgamalBls12_381RefusalDetail::OutputProductEncode {
            slot: EnvelopeOutputSlot::GeneratedPublicKey,
        },
        ElgamalBls12_381RefusalDetail::OutputProductEncode {
            slot: EnvelopeOutputSlot::WrappedEnvelope,
        },
        ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
            actual_byte_length: 16,
            min_byte_length: 32,
            max_byte_length: 64,
        },
        ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
            actual_byte_length: 96,
            min_byte_length: 32,
            max_byte_length: 64,
        },
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
        ElgamalBls12_381RefusalDetail::MalformedGroupElement {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        },
        ElgamalBls12_381RefusalDetail::IdentityGroupElement {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        },
        ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
        ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
        ElgamalBls12_381RefusalDetail::TrivialTargetElement,
        ElgamalBls12_381RefusalDetail::KeyPairMismatch,
        ElgamalBls12_381RefusalDetail::MalformedCiphertext,
        ElgamalBls12_381RefusalDetail::HashToScalarFailed,
    ];

    // Act
    let ordered: Vec<ElgamalBls12_381RefusalDetail> = expected
        .into_iter()
        .rev()
        .collect::<BTreeSet<ElgamalBls12_381RefusalDetail>>()
        .into_iter()
        .collect();

    // Assert
    assert!(expected.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered, expected);
} // refusal_detail_orders_deterministically_by_variant_and_fields

struct RefusalDetailProjectionCase {
    case_name: &'static str,
    detail: ElgamalBls12_381RefusalDetail,
    expected_kind: ElgamalBls12_381RefusalKind,
    expected_input_slot: Option<EnvelopeInputSlot>,
    expected_output_slot: Option<EnvelopeOutputSlot>,
    expected_token: &'static str,
}

/// Covers: CR-04, CR-07, BRANCH-REFUSAL-DETAIL-PROJECTIONS, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// Contract: every ElgamalBls12_381RefusalDetail variant projects its exact ElgamalBls12_381RefusalKind, optional input/output slot, and secret-free canonical Display diagnostic without Debug enum formatting.
/// Arrange: table covering all twelve ElgamalBls12_381RefusalDetail variants with their case names, expected refusal kind, input_slot, output_slot, and required canonical Display tokens.
/// Act: evaluate kind(), input_slot(), output_slot(), and Display formatting across every variant.
/// Assert: every variant returns its exact kind, input_slot, and output_slot, Display contains canonical kind and slot/length tokens, and Display omits Rust Debug PascalCase variant names.
#[test]
fn refusal_detail_projections_and_secret_free_display_cover_all_twelve_variants() {
    // Arrange
    let cases = [
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:input_receipt_decode",
            detail: ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            },
            expected_kind: ElgamalBls12_381RefusalKind::InputReceiptDecode,
            expected_input_slot: Some(EnvelopeInputSlot::RecipientPublicKey),
            expected_output_slot: None,
            expected_token: "recipient_public_key",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:output_product_encode",
            detail: ElgamalBls12_381RefusalDetail::OutputProductEncode {
                slot: EnvelopeOutputSlot::RegistrationPop,
            },
            expected_kind: ElgamalBls12_381RefusalKind::OutputProductEncode,
            expected_input_slot: None,
            expected_output_slot: Some(EnvelopeOutputSlot::RegistrationPop),
            expected_token: "registration_pop",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:seed_width_out_of_bounds",
            detail: ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
                actual_byte_length: 12,
                min_byte_length: 32,
                max_byte_length: 64,
            },
            expected_kind: ElgamalBls12_381RefusalKind::SeedWidthOutOfBounds,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "actual_byte_length=12, min_byte_length=32, max_byte_length=64",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:degenerate_key_material",
            detail: ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
            expected_kind: ElgamalBls12_381RefusalKind::DegenerateKeyMaterial,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "degenerate_key_material",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:malformed_group_element",
            detail: ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::PopStatement,
            },
            expected_kind: ElgamalBls12_381RefusalKind::MalformedGroupElement,
            expected_input_slot: Some(EnvelopeInputSlot::PopStatement),
            expected_output_slot: None,
            expected_token: "pop_statement",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:identity_group_element",
            detail: ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::WrappedEnvelope,
            },
            expected_kind: ElgamalBls12_381RefusalKind::IdentityGroupElement,
            expected_input_slot: Some(EnvelopeInputSlot::WrappedEnvelope),
            expected_output_slot: None,
            expected_token: "wrapped_envelope",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:invalid_schnorr_pop",
            detail: ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
            expected_kind: ElgamalBls12_381RefusalKind::InvalidSchnorrPop,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "invalid_schnorr_pop",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:degenerate_wrap_coins",
            detail: ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
            expected_kind: ElgamalBls12_381RefusalKind::DegenerateWrapCoins,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "degenerate_wrap_coins",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:trivial_target_element",
            detail: ElgamalBls12_381RefusalDetail::TrivialTargetElement,
            expected_kind: ElgamalBls12_381RefusalKind::TrivialTargetElement,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "trivial_target_element",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:key_pair_mismatch",
            detail: ElgamalBls12_381RefusalDetail::KeyPairMismatch,
            expected_kind: ElgamalBls12_381RefusalKind::KeyPairMismatch,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "key_pair_mismatch",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:malformed_ciphertext",
            detail: ElgamalBls12_381RefusalDetail::MalformedCiphertext,
            expected_kind: ElgamalBls12_381RefusalKind::MalformedCiphertext,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "malformed_ciphertext",
        },
        RefusalDetailProjectionCase {
            case_name: "BRANCH-REFUSAL-DETAIL-PROJECTIONS,BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE:hash_to_scalar_failed",
            detail: ElgamalBls12_381RefusalDetail::HashToScalarFailed,
            expected_kind: ElgamalBls12_381RefusalKind::HashToScalarFailed,
            expected_input_slot: None,
            expected_output_slot: None,
            expected_token: "hash_to_scalar_failed",
        },
    ];

    // Act
    // Assert
    for case in cases {
        let rendered = case.detail.to_string();
        assert_eq!(case.detail.kind(), case.expected_kind, "{}", case.case_name);
        assert_eq!(
            case.detail.input_slot(),
            case.expected_input_slot,
            "{}",
            case.case_name
        );
        assert_eq!(
            case.detail.output_slot(),
            case.expected_output_slot,
            "{}",
            case.case_name
        );
        assert!(
            rendered.contains(case.expected_kind.name()),
            "{}",
            case.case_name
        );
        assert!(rendered.contains(case.expected_token), "{}", case.case_name);
        assert!(
            !rendered.contains("InputReceiptDecode"),
            "{}",
            case.case_name
        );
        assert!(
            !rendered.contains("OutputProductEncode"),
            "{}",
            case.case_name
        );
        assert!(
            !rendered.contains("RecipientPublicKey"),
            "{}",
            case.case_name
        );
        assert!(!rendered.contains("RegistrationPop"), "{}", case.case_name);
    }
} // refusal_detail_projections_and_secret_free_display_cover_all_twelve_variants
