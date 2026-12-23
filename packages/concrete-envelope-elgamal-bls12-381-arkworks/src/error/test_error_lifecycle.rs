//! Unit tests for [`ElgamalBls12_381ArkworksError`] construction, non-consuming inspection, `std::error::Error::source`, and move-only single-use and parts extraction.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, build_single_use_commit_params,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyError, EntropyErrorConstructorParamsOverrides, EntropyMemberSourceParamsOverrides,
    build_entropy_error, build_entropy_member_source_params,
};
use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeOperation};
use envelope_port::error::{
    EnvelopeDisposition, build_populated_envelope_unconsumed_single_use_inputs,
};
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::ElgamalBls12_381InnerFamily;

use super::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParamsOverrides,
    ElgamalBls12_381ArkworksErrorPartsOverrides, ElgamalBls12_381ErrorKind,
    ElgamalBls12_381RefusalDetail, build_elgamal_bls12_381_arkworks_error,
    build_elgamal_bls12_381_arkworks_error_constructor_params,
    build_elgamal_bls12_381_arkworks_error_parts,
};

#[derive(Debug, PartialEq, Eq)]
struct NestedEntropyMemberError(u16);

impl std::fmt::Display for NestedEntropyMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nested_entropy_member_error({})", self.0)
    }
}

impl Error for NestedEntropyMemberError {}

struct ErrorCauseAccessorCase {
    case_name: &'static str,
    error: ElgamalBls12_381ArkworksError,
    expected_kind: ElgamalBls12_381ErrorKind,
    expected_family: Option<ElgamalBls12_381InnerFamily>,
    expected_disposition: EnvelopeDisposition,
    expected_entropy: Option<EntropyError>,
    expected_entropy_decl: Option<EntropyDeclarationError>,
    expected_hashing: Option<HashingError>,
    expected_hashing_decl: Option<HashingDeclarationError>,
    expected_concrete_refusal: Option<ElgamalBls12_381RefusalDetail>,
}

/// Covers: CR-04, CR-07, BRANCH-ERROR-NEW-FROM-PARAMS, BRANCH-ERROR-INSPECT-AND-DOWNCAST
/// Contract: ElgamalBls12_381ArkworksError::new and From<ElgamalBls12_381ArkworksErrorConstructorParams> construct equal values preserving operation, inner cause, nested opaque member source, and unconsumed single-use wrap coins for non-consuming inspection.
/// Arrange: two identical constructor param bundles carrying EnvelopeOperation::Wrap, an inner EntropyError boxing NestedEntropyMemberError(42), and populated BonehBoyenBls12_381AssetElGamal wrap coins.
/// Act: construct one error via ElgamalBls12_381ArkworksError::new and one via ElgamalBls12_381ArkworksError::from, then query every non-consuming accessor and downcast_inner_member_source.
/// Assert: both errors compare equal, member_identifier is ElgamalBls12_381Arkworks, operation is Wrap, kind is Entropy, inner_family is Some(Entropy), envelope_disposition is PreEffectFailure, has_unconsumed_single_use_inputs is true, unconsumed_single_use_inputs matches the expected wrap coins, cause() and entropy_error() match their whole expected values, all other cause accessors are None, and downcast_inner_member_source recovers &NestedEntropyMemberError(42).
#[test]
fn error_new_and_from_params_preserve_accessors_and_nested_downcast() {
    // Arrange
    let params_for_new = build_elgamal_bls12_381_arkworks_error_constructor_params(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Entropy(
                EntropyError::from_member_source(build_entropy_member_source_params(
                    NestedEntropyMemberError(42),
                    EntropyMemberSourceParamsOverrides::default(),
                )),
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let params_for_from = build_elgamal_bls12_381_arkworks_error_constructor_params(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Entropy(
                EntropyError::from_member_source(build_entropy_member_source_params(
                    NestedEntropyMemberError(42),
                    EntropyMemberSourceParamsOverrides::default(),
                )),
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let expected_entropy = EntropyError::from_member_source(build_entropy_member_source_params(
        NestedEntropyMemberError(42),
        EntropyMemberSourceParamsOverrides::default(),
    ));
    let expected_cause = ElgamalBls12_381ArkworksErrorCause::Entropy(
        EntropyError::from_member_source(build_entropy_member_source_params(
            NestedEntropyMemberError(42),
            EntropyMemberSourceParamsOverrides::default(),
        )),
    );
    let expected_unconsumed = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );

    // Act
    let from_new = ElgamalBls12_381ArkworksError::new(params_for_new);
    let from_into = ElgamalBls12_381ArkworksError::from(params_for_from);

    // Assert
    assert_eq!(from_new, from_into);
    assert_eq!(
        from_new.member_identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(from_new.operation(), EnvelopeOperation::Wrap);
    assert_eq!(from_new.kind(), ElgamalBls12_381ErrorKind::Entropy);
    assert_eq!(
        from_new.inner_family(),
        Some(ElgamalBls12_381InnerFamily::Entropy)
    );
    assert_eq!(
        from_new.envelope_disposition(),
        EnvelopeDisposition::PreEffectFailure
    );
    assert!(from_new.has_unconsumed_single_use_inputs());
    assert_eq!(
        from_new.unconsumed_single_use_inputs(),
        &expected_unconsumed
    );
    assert_eq!(from_new.entropy_error(), Some(&expected_entropy));
    assert_eq!(from_new.entropy_declaration_error(), None);
    assert_eq!(from_new.hashing_error(), None);
    assert_eq!(from_new.hashing_declaration_error(), None);
    assert_eq!(from_new.concrete_refusal(), None);
    assert_eq!(from_new.cause(), &expected_cause);
    assert_eq!(
        from_new.downcast_inner_member_source::<NestedEntropyMemberError>(),
        Some(&NestedEntropyMemberError(42))
    );
} // error_new_and_from_params_preserve_accessors_and_nested_downcast

/// Covers: CR-04, CR-07, BRANCH-ERROR-INSPECT-AND-DOWNCAST
/// Contract: ElgamalBls12_381ArkworksError non-consuming cause accessors return Some with the exact wrapped error or refusal detail on the active arm and None on all four inactive arms across all five ElgamalBls12_381ArkworksErrorCause variants.
/// Arrange: five named cases building ElgamalBls12_381ArkworksError for Entropy, EntropyDeclaration, Hashing, HashingDeclaration, and ConcreteRefusal via direct builder calls.
/// Act: query kind(), inner_family(), envelope_disposition(), entropy_error(), entropy_declaration_error(), hashing_error(), hashing_declaration_error(), and concrete_refusal() on each error.
/// Assert: each row matches its exact expected kind, inner_family, disposition, active typed accessor value, and None on the four inactive accessors.
#[test]
fn error_accessors_project_every_cause_variant_intact() {
    // Arrange
    let cases = [
        ErrorCauseAccessorCase {
            case_name: "BRANCH-ERROR-INSPECT-AND-DOWNCAST:entropy",
            error: build_elgamal_bls12_381_arkworks_error(
                ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                    cause: Some(ElgamalBls12_381ArkworksErrorCause::Entropy(
                        build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
                    )),
                    ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
                },
            ),
            expected_kind: ElgamalBls12_381ErrorKind::Entropy,
            expected_family: Some(ElgamalBls12_381InnerFamily::Entropy),
            expected_disposition: EnvelopeDisposition::ValueRefusal,
            expected_entropy: Some(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
            )),
            expected_entropy_decl: None,
            expected_hashing: None,
            expected_hashing_decl: None,
            expected_concrete_refusal: None,
        },
        ErrorCauseAccessorCase {
            case_name: "BRANCH-ERROR-INSPECT-AND-DOWNCAST:entropy_declaration",
            error: build_elgamal_bls12_381_arkworks_error(
                ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                    cause: Some(ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
                        EntropyDeclarationError::ZeroDrawByteLength,
                    )),
                    ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
                },
            ),
            expected_kind: ElgamalBls12_381ErrorKind::EntropyDeclaration,
            expected_family: Some(ElgamalBls12_381InnerFamily::Entropy),
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
            expected_entropy: None,
            expected_entropy_decl: Some(EntropyDeclarationError::ZeroDrawByteLength),
            expected_hashing: None,
            expected_hashing_decl: None,
            expected_concrete_refusal: None,
        },
        ErrorCauseAccessorCase {
            case_name: "BRANCH-ERROR-INSPECT-AND-DOWNCAST:hashing",
            error: build_elgamal_bls12_381_arkworks_error(
                ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                    cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                        build_hashing_error(HashingErrorConstructorParamsOverrides::default()),
                    )),
                    ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
                },
            ),
            expected_kind: ElgamalBls12_381ErrorKind::Hashing,
            expected_family: Some(ElgamalBls12_381InnerFamily::Hashing),
            expected_disposition: EnvelopeDisposition::ValueRefusal,
            expected_entropy: None,
            expected_entropy_decl: None,
            expected_hashing: Some(build_hashing_error(
                HashingErrorConstructorParamsOverrides::default(),
            )),
            expected_hashing_decl: None,
            expected_concrete_refusal: None,
        },
        ErrorCauseAccessorCase {
            case_name: "BRANCH-ERROR-INSPECT-AND-DOWNCAST:hashing_declaration",
            error: build_elgamal_bls12_381_arkworks_error(
                ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                    cause: Some(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
                        HashingDeclarationError::EmptyCanonicalEncoding,
                    )),
                    ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
                },
            ),
            expected_kind: ElgamalBls12_381ErrorKind::HashingDeclaration,
            expected_family: Some(ElgamalBls12_381InnerFamily::Hashing),
            expected_disposition: EnvelopeDisposition::PreEffectFailure,
            expected_entropy: None,
            expected_entropy_decl: None,
            expected_hashing: None,
            expected_hashing_decl: Some(HashingDeclarationError::EmptyCanonicalEncoding),
            expected_concrete_refusal: None,
        },
        ErrorCauseAccessorCase {
            case_name: "BRANCH-ERROR-INSPECT-AND-DOWNCAST:concrete_refusal",
            error: build_elgamal_bls12_381_arkworks_error(
                ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                    cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                        ElgamalBls12_381RefusalDetail::KeyPairMismatch,
                    )),
                    ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
                },
            ),
            expected_kind: ElgamalBls12_381ErrorKind::ConcreteRefusal,
            expected_family: None,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
            expected_entropy: None,
            expected_entropy_decl: None,
            expected_hashing: None,
            expected_hashing_decl: None,
            expected_concrete_refusal: Some(ElgamalBls12_381RefusalDetail::KeyPairMismatch),
        },
    ];

    // Act
    // Assert
    for case in cases {
        assert_eq!(case.error.kind(), case.expected_kind, "{}", case.case_name);
        assert_eq!(
            case.error.inner_family(),
            case.expected_family,
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.envelope_disposition(),
            case.expected_disposition,
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.entropy_error(),
            case.expected_entropy.as_ref(),
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.entropy_declaration_error(),
            case.expected_entropy_decl.as_ref(),
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.hashing_error(),
            case.expected_hashing.as_ref(),
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.hashing_declaration_error(),
            case.expected_hashing_decl.as_ref(),
            "{}",
            case.case_name
        );
        assert_eq!(
            case.error.concrete_refusal(),
            case.expected_concrete_refusal,
            "{}",
            case.case_name
        );
    }
} // error_accessors_project_every_cause_variant_intact

/// Covers: CR-04, CR-07, BRANCH-ERROR-STD-SOURCE-INNER, BRANCH-ERROR-STD-SOURCE-NONE-ON-CONCRETE-REFUSAL
/// Contract: std::error::Error::source exposes the exact underlying EntropyError, EntropyDeclarationError, HashingError, or HashingDeclarationError on inner arms and returns None on ConcreteRefusal.
/// Arrange: five ElgamalBls12_381ArkworksError values spanning Entropy, EntropyDeclaration, Hashing, HashingDeclaration, and ConcreteRefusal.
/// Act: invoke std::error::Error::source() and downcast each returned source to its exact upstream error type.
/// Assert: all four inner arms return Some and downcast to their exact upstream error values, while ConcreteRefusal returns None.
#[test]
fn error_std_source_exposes_all_four_inner_errors_and_none_for_concrete_refusal() {
    // Arrange
    let expected_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides::default());
    let expected_entropy_decl = EntropyDeclarationError::ZeroDrawByteLength;
    let expected_hashing = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let expected_hashing_decl = HashingDeclarationError::EmptyCanonicalEncoding;

    let entropy_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Entropy(
                build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            )),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );
    let entropy_decl_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
                expected_entropy_decl,
            )),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );
    let hashing_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                build_hashing_error(HashingErrorConstructorParamsOverrides::default()),
            )),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );
    let hashing_decl_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
                expected_hashing_decl.clone(),
            )),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );
    let refusal_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::TrivialTargetElement,
            )),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );

    // Act
    let entropy_source = entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyError>());
    let entropy_decl_source = entropy_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>());
    let hashing_source = hashing_err
        .source()
        .and_then(|src| src.downcast_ref::<HashingError>());
    let hashing_decl_source = hashing_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<HashingDeclarationError>());
    let refusal_source = refusal_err.source();

    // Assert
    assert_eq!(entropy_source, Some(&expected_entropy));
    assert_eq!(entropy_decl_source, Some(&expected_entropy_decl));
    assert_eq!(hashing_source, Some(&expected_hashing));
    assert_eq!(hashing_decl_source, Some(&expected_hashing_decl));
    assert!(refusal_source.is_none());
} // error_std_source_exposes_all_four_inner_errors_and_none_for_concrete_refusal

/// Covers: CR-04, CR-07, BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS
/// Contract: into_unconsumed_single_use_inputs and into_parts move unconsumed WrapCoinsProduct inputs out intact without committing them so the caller can verify constant-time equality and commit them once.
/// Arrange: two ElgamalBls12_381ArkworksError instances carrying BonehBoyenBls12_381EntitlementElGamal wrap coins alongside an expected ElgamalBls12_381ArkworksErrorParts value built via build_elgamal_bls12_381_arkworks_error_parts.
/// Act: consume the first error via into_unconsumed_single_use_inputs(), consume the second via into_parts(), and commit the recovered WrapCoinsProduct under OutputEmission.
/// Assert: recovered single-use inputs match expected WrapCoinsProduct under constant-time equality, into_parts matches expected ElgamalBls12_381ArkworksErrorParts, and committing the recovered coins succeeds under OutputEmission.
#[test]
fn error_consuming_extractors_move_single_use_inputs_and_parts_intact() {
    // Arrange
    let first = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let second = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let expected_parts =
        build_elgamal_bls12_381_arkworks_error_parts(ElgamalBls12_381ArkworksErrorPartsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        });
    let expected_bundle = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );
    let expected_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal),
        ..WrapCoinsProductConstructorParamsOverrides::default()
    });

    // Act
    let recovered_bundle = first.into_unconsumed_single_use_inputs();
    let parts = second.into_parts();

    // Assert
    assert_eq!(recovered_bundle, expected_bundle);
    assert_eq!(parts, expected_parts);
    assert_eq!(parts.unconsumed_single_use_inputs, expected_bundle);
    let recovered_coins = recovered_bundle.into_wrap_coins();
    assert_eq!(recovered_coins, Some(expected_coins));
    if let Some(coins) = recovered_coins {
        let receipt = coins.commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ));
        assert!(receipt.is_ok());
    }
} // error_consuming_extractors_move_single_use_inputs_and_parts_intact
