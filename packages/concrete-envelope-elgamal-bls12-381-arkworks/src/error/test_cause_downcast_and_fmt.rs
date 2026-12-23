//! Unit tests for [`ElgamalBls12_381ArkworksErrorCause`] nested opaque-source downcasting, `PartialEq`, and secret-free `Display`.

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides,
    EntropyMemberSourceParamsOverrides, build_entropy_error, build_entropy_member_source_params,
};
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, HashingRefusalDetail, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};

use super::{ElgamalBls12_381ArkworksErrorCause, ElgamalBls12_381RefusalDetail};

#[derive(Debug, PartialEq, Eq)]
struct AlternateInnerMemberError(u16);

impl std::fmt::Display for AlternateInnerMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate_inner_member_error({})", self.0)
    }
}

impl std::error::Error for AlternateInnerMemberError {}

/// Covers: CR-04, CR-07, BRANCH-CAUSE-DOWNCAST-INNER-MEMBER-SOURCE-MATCH, BRANCH-CAUSE-DOWNCAST-INNER-MEMBER-SOURCE-MISMATCH-OR-ABSENT
/// Contract: downcast_inner_member_source::<E> recovers the exact nested opaque member error on Entropy and Hashing arms when E matches, and returns None on mismatched E, family refusal details, or non-family arms.
/// Arrange: an Entropy cause carrying AlternateInnerMemberError(77), a Hashing cause carrying HashingSyntheticMemberError(ExpandXof, 505), an Entropy refusal-detail cause, a Hashing refusal-detail cause, EntropyDeclaration, HashingDeclaration, and ConcreteRefusal causes.
/// Act: invoke downcast_inner_member_source for matching and mismatching concrete error types across all seven causes.
/// Assert: matching downcasts recover Some(&AlternateInnerMemberError(77)) and Some(&HashingSyntheticMemberError { ExpandXof, 505 }), while mismatched types, refusal details, declaration arms, and ConcreteRefusal return None.
#[test]
fn cause_downcast_inner_member_source_recovers_matching_nested_sources_and_none_otherwise() {
    // Arrange
    let entropy_member_cause = ElgamalBls12_381ArkworksErrorCause::Entropy(
        EntropyError::from_member_source(build_entropy_member_source_params(
            AlternateInnerMemberError(77),
            EntropyMemberSourceParamsOverrides::default(),
        )),
    );
    let expected_hashing_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::ExpandXof),
            detail_code: Some(505),
        });
    let hashing_member_cause = ElgamalBls12_381ArkworksErrorCause::Hashing(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(expected_hashing_member),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        },
    ));
    let entropy_refusal_cause = ElgamalBls12_381ArkworksErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides::default(),
    ));
    let hashing_refusal_cause = ElgamalBls12_381ArkworksErrorCause::Hashing(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                disposition: HashingPostCustodyDisposition::SettledPostEffect,
                detail: HashingRefusalDetail::KeyPayloadMismatch,
            }),
        },
    ));
    let entropy_decl_cause = ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
        EntropyDeclarationError::ZeroDrawByteLength,
    );
    let hashing_decl_cause = ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
        HashingDeclarationError::EmptyCanonicalEncoding,
    );
    let concrete_refusal_cause = ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
        ElgamalBls12_381RefusalDetail::MalformedCiphertext,
    );

    // Act
    let recovered_entropy =
        entropy_member_cause.downcast_inner_member_source::<AlternateInnerMemberError>();
    let mismatched_entropy =
        entropy_member_cause.downcast_inner_member_source::<HashingSyntheticMemberError>();
    let recovered_hashing =
        hashing_member_cause.downcast_inner_member_source::<HashingSyntheticMemberError>();
    let mismatched_hashing =
        hashing_member_cause.downcast_inner_member_source::<AlternateInnerMemberError>();

    // Assert
    assert_eq!(recovered_entropy, Some(&AlternateInnerMemberError(77)));
    assert_eq!(mismatched_entropy, None);
    assert_eq!(recovered_hashing, Some(&expected_hashing_member));
    assert_eq!(mismatched_hashing, None);
    assert_eq!(
        entropy_refusal_cause.downcast_inner_member_source::<AlternateInnerMemberError>(),
        None
    );
    assert_eq!(
        hashing_refusal_cause.downcast_inner_member_source::<HashingSyntheticMemberError>(),
        None
    );
    assert_eq!(
        entropy_decl_cause.downcast_inner_member_source::<EntropyDeclarationError>(),
        None
    );
    assert_eq!(
        hashing_decl_cause.downcast_inner_member_source::<HashingDeclarationError>(),
        None
    );
    assert_eq!(
        concrete_refusal_cause.downcast_inner_member_source::<AlternateInnerMemberError>(),
        None
    );
} // cause_downcast_inner_member_source_recovers_matching_nested_sources_and_none_otherwise

/// Covers: CR-04, CR-07, BRANCH-CAUSE-EQUALITY-AND-DISPLAY
/// Contract: ElgamalBls12_381ArkworksErrorCause::eq compares matching arms via inner PartialEq and returns false across differing arms, and Display formats kind().name() alongside the wrapped inner Display output.
/// Arrange: matching, same-arm unequal, and cross-arm causes across all five ElgamalBls12_381ArkworksErrorCause variants built directly via their builders.
/// Act: compare equal pairs, same-arm unequal pairs across all five arms, cross-arm pairs, and format Display on all five variants.
/// Assert: equal pairs compare true, same-arm unequal pairs across all five arms and all cross-arm pairs compare false, and every Display string begins with kind().name() followed by the wrapped inner Display text.
#[test]
fn cause_equality_and_secret_free_display_cover_all_five_arms() {
    // Arrange
    let expected_entropy_display = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        ..EntropyErrorConstructorParamsOverrides::default()
    })
    .to_string();
    let expected_hashing_display = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PostCustodyRefusal {
            disposition: HashingPostCustodyDisposition::SettledPostEffect,
            detail: HashingRefusalDetail::KeyPayloadMismatch,
        }),
    })
    .to_string();
    let left_arms = [
        ElgamalBls12_381ArkworksErrorCause::Entropy(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        )),
        ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        ElgamalBls12_381ArkworksErrorCause::Hashing(build_hashing_error(
            HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::SettledPostEffect,
                    detail: HashingRefusalDetail::KeyPayloadMismatch,
                }),
            },
        )),
        ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
            HashingDeclarationError::EmptyCanonicalEncoding,
        ),
        ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
        ),
    ];
    let right_arms = [
        ElgamalBls12_381ArkworksErrorCause::Entropy(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        )),
        ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        ElgamalBls12_381ArkworksErrorCause::Hashing(build_hashing_error(
            HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::SettledPostEffect,
                    detail: HashingRefusalDetail::KeyPayloadMismatch,
                }),
            },
        )),
        ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
            HashingDeclarationError::EmptyCanonicalEncoding,
        ),
        ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
        ),
    ];
    let different_entropy = ElgamalBls12_381ArkworksErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            ..EntropyErrorConstructorParamsOverrides::default()
        },
    ));
    let different_entropy_decl = ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(
        EntropyDeclarationError::UnknownIdentifierSpelling,
    );
    let different_hashing = ElgamalBls12_381ArkworksErrorCause::Hashing(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                detail: HashingRefusalDetail::LiveLeaseConflict,
            }),
        },
    ));
    let different_hashing_decl = ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(
        HashingDeclarationError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 0,
        },
    );
    let different_refusal = ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
        ElgamalBls12_381RefusalDetail::KeyPairMismatch,
    );

    // Act
    let rendered: Vec<String> = left_arms.iter().map(ToString::to_string).collect();

    // Assert
    for (left_idx, left) in left_arms.iter().enumerate() {
        for (right_idx, right) in right_arms.iter().enumerate() {
            assert_eq!(left == right, left_idx == right_idx);
        }
    }
    assert_ne!(left_arms[0], different_entropy);
    assert_ne!(left_arms[1], different_entropy_decl);
    assert_ne!(left_arms[2], different_hashing);
    assert_ne!(left_arms[3], different_hashing_decl);
    assert_ne!(left_arms[4], different_refusal);
    for (cause, text) in left_arms.iter().zip(rendered.iter()) {
        assert!(text.starts_with(cause.kind().name()));
    }
    assert!(rendered[0].contains(&expected_entropy_display));
    assert!(rendered[1].contains(&EntropyDeclarationError::ZeroDrawByteLength.to_string()));
    assert!(rendered[2].contains(&expected_hashing_display));
    assert!(rendered[3].contains(&HashingDeclarationError::EmptyCanonicalEncoding.to_string()));
    assert!(rendered[4].contains("invalid_schnorr_pop"));
} // cause_equality_and_secret_free_display_cover_all_five_arms
