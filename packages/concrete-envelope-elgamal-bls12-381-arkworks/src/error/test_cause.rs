//! Unit tests for [`ElgamalBls12_381ArkworksErrorCause`] projections and pre-effect disposition mapping across all five cause arms.

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOutputSlot};
use envelope_port::error::EnvelopeDisposition;
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingPostCustodyDisposition, HashingRecoverableDisposition, HashingRefusalDetail,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};

use crate::declaration::ElgamalBls12_381InnerFamily;

use super::{
    ElgamalBls12_381ArkworksErrorCause, ElgamalBls12_381ErrorKind, ElgamalBls12_381RefusalDetail,
};

struct EntropyDispositionCase {
    case_name: &'static str,
    inner: EntropyError,
    expected_inner: EntropyError,
    expected_envelope_disposition: EnvelopeDisposition,
}

/// Covers: CR-04, CR-07, BRANCH-CAUSE-ENTROPY-ERROR
/// Contract: ElgamalBls12_381ArkworksErrorCause::Entropy preserves inner EntropyError unchanged, reports kind Entropy and inner_family Some(Entropy), exposes only entropy_error(), and maps ValueRefusal to ValueRefusal and every other EntropyDisposition to PreEffectFailure.
/// Arrange: four named cases spanning all four EntropyDisposition variants built directly via build_entropy_error.
/// Act: wrap each EntropyError in ElgamalBls12_381ArkworksErrorCause::Entropy and inspect kind(), inner_family(), envelope_disposition(), and all five typed cause accessors.
/// Assert: ValueRefusal maps to EnvelopeDisposition::ValueRefusal, PreEffectFailure/SettledPostEffectFailure/AmbiguousInFlightFailure map to EnvelopeDisposition::PreEffectFailure, kind is Entropy, inner_family is Some(Entropy), entropy_error() equals the exact wrapped EntropyError, and all other accessors are None.
#[test]
fn cause_entropy_error_preserves_inner_error_and_maps_all_four_dispositions() {
    // Arrange
    let cases = [
        EntropyDispositionCase {
            case_name: "BRANCH-CAUSE-ENTROPY-ERROR:value_refusal",
            inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_envelope_disposition: EnvelopeDisposition::ValueRefusal,
        },
        EntropyDispositionCase {
            case_name: "BRANCH-CAUSE-ENTROPY-ERROR:pre_effect_failure",
            inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_envelope_disposition: EnvelopeDisposition::PreEffectFailure,
        },
        EntropyDispositionCase {
            case_name: "BRANCH-CAUSE-ENTROPY-ERROR:settled_post_effect_failure",
            inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::SettledPostEffectFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::SettledPostEffectFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_envelope_disposition: EnvelopeDisposition::PreEffectFailure,
        },
        EntropyDispositionCase {
            case_name: "BRANCH-CAUSE-ENTROPY-ERROR:ambiguous_in_flight_failure",
            inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_inner: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                ..EntropyErrorConstructorParamsOverrides::default()
            }),
            expected_envelope_disposition: EnvelopeDisposition::PreEffectFailure,
        },
    ];

    // Act
    // Assert
    for case in cases {
        let cause = ElgamalBls12_381ArkworksErrorCause::Entropy(case.inner);

        assert_eq!(
            cause.kind(),
            ElgamalBls12_381ErrorKind::Entropy,
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.inner_family(),
            Some(ElgamalBls12_381InnerFamily::Entropy),
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.envelope_disposition(),
            case.expected_envelope_disposition,
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.entropy_error(),
            Some(&case.expected_inner),
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.entropy_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(cause.hashing_error(), None, "{}", case.case_name);
        assert_eq!(
            cause.hashing_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(cause.concrete_refusal(), None, "{}", case.case_name);
    }
} // cause_entropy_error_preserves_inner_error_and_maps_all_four_dispositions

/// Covers: CR-04, CR-07, BRANCH-CAUSE-ENTROPY-DECLARATION-ERROR
/// Contract: ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration preserves inner EntropyDeclarationError unchanged, reports kind EntropyDeclaration, inner_family Some(Entropy), disposition PreEffectFailure, and returns Some only on entropy_declaration_error().
/// Arrange: EntropyDeclarationError::ZeroDrawByteLength wrapped in ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration.
/// Act: inspect kind(), inner_family(), envelope_disposition(), and all five typed cause accessors.
/// Assert: kind is EntropyDeclaration, inner_family is Some(Entropy), disposition is PreEffectFailure, entropy_declaration_error() returns Some(&ZeroDrawByteLength), and all other accessors are None.
#[test]
fn cause_entropy_declaration_error_projects_kind_family_and_pre_effect_disposition() {
    // Arrange
    let inner = EntropyDeclarationError::ZeroDrawByteLength;
    let cause = ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(inner);

    // Act
    let kind = cause.kind();
    let family = cause.inner_family();
    let disposition = cause.envelope_disposition();

    // Assert
    assert_eq!(kind, ElgamalBls12_381ErrorKind::EntropyDeclaration);
    assert_eq!(family, Some(ElgamalBls12_381InnerFamily::Entropy));
    assert_eq!(disposition, EnvelopeDisposition::PreEffectFailure);
    assert_eq!(cause.entropy_error(), None);
    assert_eq!(cause.entropy_declaration_error(), Some(&inner));
    assert_eq!(cause.hashing_error(), None);
    assert_eq!(cause.hashing_declaration_error(), None);
    assert_eq!(cause.concrete_refusal(), None);
} // cause_entropy_declaration_error_projects_kind_family_and_pre_effect_disposition

struct HashingDispositionCase {
    case_name: &'static str,
    inner: HashingError,
    expected_inner: HashingError,
    expected_disposition: EnvelopeDisposition,
}

/// Covers: CR-04, CR-07, BRANCH-CAUSE-HASHING-ERROR
/// Contract: ElgamalBls12_381ArkworksErrorCause::Hashing preserves inner HashingError unchanged, reports kind Hashing and inner_family Some(Hashing), exposes only hashing_error(), and maps ValueRefusal to ValueRefusal and every other HashingDisposition to PreEffectFailure.
/// Arrange: four named cases spanning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure built directly via build_hashing_error.
/// Act: wrap each HashingError in ElgamalBls12_381ArkworksErrorCause::Hashing and inspect kind(), inner_family(), envelope_disposition(), and all five typed cause accessors.
/// Assert: ValueRefusal maps to EnvelopeDisposition::ValueRefusal, all other HashingDisposition variants map to EnvelopeDisposition::PreEffectFailure, kind is Hashing, inner_family is Some(Hashing), hashing_error() equals the exact wrapped HashingError, and all other accessors are None.
#[test]
fn cause_hashing_error_preserves_inner_error_and_maps_all_four_dispositions() {
    // Arrange
    let cases = [
        HashingDispositionCase {
            case_name: "BRANCH-CAUSE-HASHING-ERROR:value_refusal",
            inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                }),
            }),
            expected_inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                }),
            }),
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        HashingDispositionCase {
            case_name: "BRANCH-CAUSE-HASHING-ERROR:pre_effect_failure",
            inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::PreEffectFailure,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                }),
            }),
            expected_inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::PreEffectFailure,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                }),
            }),
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
        },
        HashingDispositionCase {
            case_name: "BRANCH-CAUSE-HASHING-ERROR:settled_post_effect_failure",
            inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyMember {
                    disposition: HashingPostCustodyDisposition::SettledPostEffect,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                }),
            }),
            expected_inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyMember {
                    disposition: HashingPostCustodyDisposition::SettledPostEffect,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                }),
            }),
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
        },
        HashingDispositionCase {
            case_name: "BRANCH-CAUSE-HASHING-ERROR:ambiguous_in_flight_failure",
            inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                    detail: HashingRefusalDetail::LiveLeaseConflict,
                }),
            }),
            expected_inner: build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                    detail: HashingRefusalDetail::LiveLeaseConflict,
                }),
            }),
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
        },
    ];

    // Act
    // Assert
    for case in cases {
        let cause = ElgamalBls12_381ArkworksErrorCause::Hashing(case.inner);

        assert_eq!(
            cause.kind(),
            ElgamalBls12_381ErrorKind::Hashing,
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.inner_family(),
            Some(ElgamalBls12_381InnerFamily::Hashing),
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.envelope_disposition(),
            case.expected_disposition,
            "{}",
            case.case_name
        );
        assert_eq!(cause.entropy_error(), None, "{}", case.case_name);
        assert_eq!(
            cause.entropy_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.hashing_error(),
            Some(&case.expected_inner),
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.hashing_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(cause.concrete_refusal(), None, "{}", case.case_name);
    }
} // cause_hashing_error_preserves_inner_error_and_maps_all_four_dispositions

/// Covers: CR-04, CR-07, BRANCH-CAUSE-HASHING-DECLARATION-ERROR
/// Contract: ElgamalBls12_381ArkworksErrorCause::HashingDeclaration preserves inner HashingDeclarationError unchanged, reports kind HashingDeclaration, inner_family Some(Hashing), disposition PreEffectFailure, and returns Some only on hashing_declaration_error().
/// Arrange: HashingDeclarationError::EmptyCanonicalEncoding wrapped in ElgamalBls12_381ArkworksErrorCause::HashingDeclaration.
/// Act: inspect kind(), inner_family(), envelope_disposition(), and all five typed cause accessors.
/// Assert: kind is HashingDeclaration, inner_family is Some(Hashing), disposition is PreEffectFailure, hashing_declaration_error() returns Some(&EmptyCanonicalEncoding), and all other accessors are None.
#[test]
fn cause_hashing_declaration_error_projects_kind_family_and_pre_effect_disposition() {
    // Arrange
    let inner = HashingDeclarationError::EmptyCanonicalEncoding;
    let cause = ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(inner.clone());

    // Act
    let kind = cause.kind();
    let family = cause.inner_family();
    let disposition = cause.envelope_disposition();

    // Assert
    assert_eq!(kind, ElgamalBls12_381ErrorKind::HashingDeclaration);
    assert_eq!(family, Some(ElgamalBls12_381InnerFamily::Hashing));
    assert_eq!(disposition, EnvelopeDisposition::PreEffectFailure);
    assert_eq!(cause.entropy_error(), None);
    assert_eq!(cause.entropy_declaration_error(), None);
    assert_eq!(cause.hashing_error(), None);
    assert_eq!(cause.hashing_declaration_error(), Some(&inner));
    assert_eq!(cause.concrete_refusal(), None);
} // cause_hashing_declaration_error_projects_kind_family_and_pre_effect_disposition

struct ConcreteRefusalDispositionCase {
    case_name: &'static str,
    detail: ElgamalBls12_381RefusalDetail,
    expected_disposition: EnvelopeDisposition,
}

/// Covers: CR-04, BRANCH-CAUSE-CONCRETE-REFUSAL
/// Contract: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal reports kind ConcreteRefusal, inner_family None, Some(detail) on concrete_refusal(), PreEffectFailure solely on OutputProductEncode, and ValueRefusal on all other eleven refusal detail variants.
/// Arrange: twelve named cases covering all twelve ElgamalBls12_381RefusalDetail variants paired with their expected EnvelopeDisposition.
/// Act: wrap each detail in ConcreteRefusal and inspect kind(), inner_family(), envelope_disposition(), and all five typed cause accessors.
/// Assert: OutputProductEncode maps to PreEffectFailure, all other eleven variants map to ValueRefusal, inner_family is None, concrete_refusal() matches Some(detail), and all inner error accessors are None.
#[test]
fn cause_concrete_refusal_maps_output_encode_to_pre_effect_and_others_to_value_refusal() {
    // Arrange
    let cases = [
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:input_receipt_decode",
            detail: ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::KeyGenerationSeed,
            },
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:output_product_encode",
            detail: ElgamalBls12_381RefusalDetail::OutputProductEncode {
                slot: EnvelopeOutputSlot::WrappedEnvelope,
            },
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:seed_width_out_of_bounds",
            detail: ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
                actual_byte_length: 16,
                min_byte_length: 32,
                max_byte_length: 64,
            },
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:degenerate_key_material",
            detail: ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:malformed_group_element",
            detail: ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            },
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:identity_group_element",
            detail: ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            },
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:invalid_schnorr_pop",
            detail: ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:degenerate_wrap_coins",
            detail: ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:trivial_target_element",
            detail: ElgamalBls12_381RefusalDetail::TrivialTargetElement,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:key_pair_mismatch",
            detail: ElgamalBls12_381RefusalDetail::KeyPairMismatch,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:malformed_ciphertext",
            detail: ElgamalBls12_381RefusalDetail::MalformedCiphertext,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
        ConcreteRefusalDispositionCase {
            case_name: "BRANCH-CAUSE-CONCRETE-REFUSAL:hash_to_scalar_failed",
            detail: ElgamalBls12_381RefusalDetail::HashToScalarFailed,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
        },
    ];

    // Act
    // Assert
    for case in cases {
        let cause = ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(case.detail);
        assert_eq!(
            cause.kind(),
            ElgamalBls12_381ErrorKind::ConcreteRefusal,
            "{}",
            case.case_name
        );
        assert_eq!(cause.inner_family(), None, "{}", case.case_name);
        assert_eq!(
            cause.envelope_disposition(),
            case.expected_disposition,
            "{}",
            case.case_name
        );
        assert_eq!(cause.entropy_error(), None, "{}", case.case_name);
        assert_eq!(
            cause.entropy_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(cause.hashing_error(), None, "{}", case.case_name);
        assert_eq!(
            cause.hashing_declaration_error(),
            None,
            "{}",
            case.case_name
        );
        assert_eq!(
            cause.concrete_refusal(),
            Some(case.detail),
            "{}",
            case.case_name
        );
    }
} // cause_concrete_refusal_maps_output_encode_to_pre_effect_and_others_to_value_refusal
