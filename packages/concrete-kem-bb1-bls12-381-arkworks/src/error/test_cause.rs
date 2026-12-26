//! Unit tests for `Bb1Bls12_381ArkworksErrorCause` projections, dispositions, inner-error borrows, and `Error::source` traversal.

use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    EntropyRefusalDetail, build_entropy_error,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingPostCustodyDisposition, HashingRecoverableDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfDisposition, KdfError, KdfErrorConstructorParamsOverrides, KdfUnconsumedInputs,
    SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides, build_kdf_error,
    build_synthetic_kdf_member_error,
};
use kem_port::declaration::{
    KemDeclarationError, KemIdentifier, KemInputSlot, KemOutputSlot, KemSupportedScopes,
};
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::{
    Bb1Bls12_381ArkworksDeclarationError, Bb1Bls12_381ArkworksVerificationPosture,
};

use super::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorKind,
    Bb1Bls12_381ArkworksPairingCheckFailure, Bb1Bls12_381ArkworksPreEffectDisposition,
    Bb1Bls12_381ArkworksScalarFailure,
};

/// Covers: CR-08, CD-08, BRANCH-CAUSE-KIND-PROJECTION, BRANCH-CAUSE-DISPOSITION-LOCAL-VALUE-REFUSAL, BRANCH-CAUSE-LOCAL-NO-INNER-SOURCE
/// Contract: every Bb1Bls12_381ArkworksErrorCause arm projects to its matching Bb1Bls12_381ArkworksErrorKind, local/declaration arms classify as ValueRefusal, and local concrete arms return None from all inner-error accessors and std_error_source.
/// Arrange: all eleven closed Bb1Bls12_381ArkworksErrorCause variants constructed from owning port builders and local refusal variants.
/// Act:     query kind(), pre_effect_disposition(), all five typed inner-error accessors, and std_error_source() across all eleven variants.
/// Assert:  every variant matches its expected kind and ValueRefusal disposition, and every local concrete variant returns None from all five inner-error accessors and std_error_source().
#[test]
fn cause_kind_and_local_value_refusal_dispositions_cover_all_eleven_variants() {
    // Arrange
    let cases: Vec<(
        Bb1Bls12_381ArkworksErrorCause,
        Bb1Bls12_381ArkworksErrorKind,
        bool,
    )> = vec![
        (
            Bb1Bls12_381ArkworksErrorCause::Entropy {
                member: EntropyIdentifier::Os,
                requested_bytes: 32,
                source: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            Bb1Bls12_381ArkworksErrorKind::Entropy,
            false,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::Hashing {
                member: HashingIdentifier::CtMerkle,
                hashing_operation: HashingOperationKind::DigestBytes64,
                source: build_hashing_error(HashingErrorConstructorParamsOverrides::default()),
            },
            Bb1Bls12_381ArkworksErrorKind::Hashing,
            false,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::Kdf {
                member: KdfIdentifier::Kmac256,
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                domain_profile: KdfDomainProfile::ParameterSetIssuanceSeed,
                source: build_kdf_error(KdfErrorConstructorParamsOverrides {
                    disposition: Some(KdfDisposition::ValueRefusal),
                    unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                    ..Default::default()
                }),
            },
            Bb1Bls12_381ArkworksErrorKind::Kdf,
            false,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::Declaration(
                Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
                    member: HashingIdentifier::CtMerkle,
                },
            ),
            Bb1Bls12_381ArkworksErrorKind::Declaration,
            false,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::KemDeclaration(
                KemDeclarationError::UnsupportedIdentityScopeForMember {
                    identifier: KemIdentifier::C12MpCat5,
                    attempted_scope: IdentityScope::Entitlement,
                    supported_scopes: KemSupportedScopes::AssetOnly,
                },
            ),
            Bb1Bls12_381ArkworksErrorKind::KemDeclaration,
            false,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden,
            Bb1Bls12_381ArkworksErrorKind::HolderGrantForbidden,
            true,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                slot: KemInputSlot::Capsule,
                reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
            },
            Bb1Bls12_381ArkworksErrorKind::InputEncoding,
            true,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture:
                    Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::CapsuleWellFormedness,
            },
            Bb1Bls12_381ArkworksErrorKind::PairingVerification,
            true,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
                reason: Bb1Bls12_381ArkworksScalarFailure::NonInvertibleDenominator,
            },
            Bb1Bls12_381ArkworksErrorKind::ScalarArithmetic,
            true,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
                input_slot: KemInputSlot::Credential,
                mismatch: Bb1Bls12_381ArkworksBindingMismatch::ScopeBoundary,
            },
            Bb1Bls12_381ArkworksErrorKind::CrossSlotBinding,
            true,
        ),
        (
            Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                slot: KemOutputSlot::EncapsulatedKey,
                reason: Bb1Bls12_381ArkworksCodecFailure::OversizedPayload,
            },
            Bb1Bls12_381ArkworksErrorKind::OutputEncoding,
            true,
        ),
    ];

    // Act
    let observed: Vec<(
        Bb1Bls12_381ArkworksErrorKind,
        Bb1Bls12_381ArkworksPreEffectDisposition,
        bool,
    )> = cases
        .iter()
        .map(|(cause, _, _)| {
            let all_sources_none = cause.entropy_error().is_none()
                && cause.hashing_error().is_none()
                && cause.kdf_error().is_none()
                && cause.declaration_error().is_none()
                && cause.kem_declaration_error().is_none()
                && cause.std_error_source().is_none();
            (
                cause.kind(),
                cause.pre_effect_disposition(),
                all_sources_none,
            )
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), Bb1Bls12_381ArkworksErrorKind::ALL.len());
    for ((_, expected_kind, is_local_without_source), (kind, disposition, all_sources_none)) in
        cases.iter().zip(observed.iter())
    {
        assert_eq!(*kind, *expected_kind);
        assert_eq!(
            *disposition,
            Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
        );
        if *is_local_without_source {
            assert!(*all_sources_none);
        }
    }
} // cause_kind_and_local_value_refusal_dispositions_cover_all_eleven_variants

/// Covers: CR-08, BRANCH-CAUSE-DISPOSITION-INNER-VALUE-REFUSAL, BRANCH-CAUSE-DISPOSITION-INNER-NON-VALUE-PRE-EFFECT
/// Contract: inner ValueRefusal maps to ValueRefusal while inner PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure map to PreEffectFailure without altering the inner error.
/// Arrange: Entropy, Hashing, and Kdf causes across all four closed family dispositions alongside expected inner error values from owning builders.
/// Act:     evaluate pre_effect_disposition() and typed inner-error borrows on every arranged cause.
/// Assert:  outer pre_effect_disposition matches ValueRefusal or PreEffectFailure and each inner-error borrow equals the whole expected inner family error unchanged.
#[test]
fn cause_inner_family_dispositions_preserve_value_refusal_and_map_non_value_to_pre_effect() {
    // Arrange
    let entropy_cases: Vec<(
        Bb1Bls12_381ArkworksErrorCause,
        Bb1Bls12_381ArkworksPreEffectDisposition,
        EntropyError,
    )> = EntropyDisposition::ALL
        .into_iter()
        .map(|disposition| {
            let expected_outer = match disposition {
                EntropyDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            };
            let source = build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(EntropyErrorCause::RefusalDetail(
                    EntropyRefusalDetail::LiveLeaseConflict,
                )),
            });
            let expected_inner = build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(EntropyErrorCause::RefusalDetail(
                    EntropyRefusalDetail::LiveLeaseConflict,
                )),
            });
            (
                Bb1Bls12_381ArkworksErrorCause::Entropy {
                    member: EntropyIdentifier::Os,
                    requested_bytes: 64,
                    source,
                },
                expected_outer,
                expected_inner,
            )
        })
        .collect();

    let hashing_cases: Vec<(
        Bb1Bls12_381ArkworksErrorCause,
        Bb1Bls12_381ArkworksPreEffectDisposition,
        HashingError,
    )> = HashingDisposition::ALL
        .into_iter()
        .map(|disposition| {
            let expected_outer = match disposition {
                HashingDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                HashingDisposition::PreEffectFailure
                | HashingDisposition::SettledPostEffectFailure
                | HashingDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            };
            let synthetic_overrides = HashingSyntheticMemberErrorOverrides {
                operation: Some(HashingOperationKind::DigestBytes64),
                detail_code: Some(77),
            };
            let make_origin = || match disposition {
                HashingDisposition::ValueRefusal => HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(synthetic_overrides)),
                    unconsumed_single_use_inputs: Vec::new(),
                },
                HashingDisposition::PreEffectFailure => HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::PreEffectFailure,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(synthetic_overrides)),
                    unconsumed_single_use_inputs: Vec::new(),
                },
                HashingDisposition::SettledPostEffectFailure => {
                    HashingErrorOrigin::PostCustodyMember {
                        disposition: HashingPostCustodyDisposition::SettledPostEffect,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(synthetic_overrides)),
                    }
                }
                HashingDisposition::AmbiguousInFlightFailure => {
                    HashingErrorOrigin::PostCustodyMember {
                        disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(synthetic_overrides)),
                    }
                }
            };
            let source = build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(make_origin()),
            });
            let expected_inner = build_hashing_error(HashingErrorConstructorParamsOverrides {
                origin: Some(make_origin()),
            });
            (
                Bb1Bls12_381ArkworksErrorCause::Hashing {
                    member: HashingIdentifier::CtMerkle,
                    hashing_operation: HashingOperationKind::DigestBytes64,
                    source,
                },
                expected_outer,
                expected_inner,
            )
        })
        .collect();

    let kdf_cases: Vec<(
        Bb1Bls12_381ArkworksErrorCause,
        Bb1Bls12_381ArkworksPreEffectDisposition,
        KdfError,
    )> = KdfDisposition::ALL
        .into_iter()
        .map(|disposition| {
            let expected_outer = match disposition {
                KdfDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                KdfDisposition::PreEffectFailure
                | KdfDisposition::SettledPostEffectFailure
                | KdfDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            };
            let source = build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..Default::default()
            });
            let expected_inner = build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..Default::default()
            });
            (
                Bb1Bls12_381ArkworksErrorCause::Kdf {
                    member: KdfIdentifier::Kmac256,
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    domain_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
                    source,
                },
                expected_outer,
                expected_inner,
            )
        })
        .collect();

    // Act
    let entropy_dispositions: Vec<Bb1Bls12_381ArkworksPreEffectDisposition> = entropy_cases
        .iter()
        .map(|(cause, _, _)| cause.pre_effect_disposition())
        .collect();
    let hashing_dispositions: Vec<Bb1Bls12_381ArkworksPreEffectDisposition> = hashing_cases
        .iter()
        .map(|(cause, _, _)| cause.pre_effect_disposition())
        .collect();
    let kdf_dispositions: Vec<Bb1Bls12_381ArkworksPreEffectDisposition> = kdf_cases
        .iter()
        .map(|(cause, _, _)| cause.pre_effect_disposition())
        .collect();

    // Assert
    for ((cause, expected_outer, expected_inner), observed_outer) in
        entropy_cases.iter().zip(entropy_dispositions.iter())
    {
        assert_eq!(*observed_outer, *expected_outer);
        assert_eq!(cause.entropy_error(), Some(expected_inner));
    }
    for ((cause, expected_outer, expected_inner), observed_outer) in
        hashing_cases.iter().zip(hashing_dispositions.iter())
    {
        assert_eq!(*observed_outer, *expected_outer);
        assert_eq!(cause.hashing_error(), Some(expected_inner));
    }
    for ((cause, expected_outer, expected_inner), observed_outer) in
        kdf_cases.iter().zip(kdf_dispositions.iter())
    {
        assert_eq!(*observed_outer, *expected_outer);
        assert_eq!(cause.kdf_error(), Some(expected_inner));
    }
} // cause_inner_family_dispositions_preserve_value_refusal_and_map_non_value_to_pre_effect

/// Covers: CR-08, BRANCH-CAUSE-BORROW-PRESERVED-INNER-ERROR
/// Contract: typed accessors borrow preserved inner errors on their matching arm (and None elsewhere), and std_error_source exposes the inner error so callers can traverse nested opaque member sources via Error::source.
/// Arrange: Entropy, Hashing, Kdf, Declaration, and KemDeclaration causes with known nested opaque member errors and expected whole inner error values from owning builders.
/// Act:     invoke all typed inner-error accessors and std_error_source() (plus nested source() downcasts) on all five causes.
/// Assert:  each matching typed accessor and std_error_source downcast equals its whole expected inner error, non-matching accessors return None, and nested opaque member downcasts equal their whole expected member errors.
#[test]
fn cause_borrows_preserved_inner_errors_and_exposes_std_error_source_chain() {
    // Arrange
    let expected_entropy_member = EntropyDeclarationError::ZeroDrawByteLength;
    let expected_entropy_error = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::MemberSource(Box::new(
            expected_entropy_member,
        ))),
    });
    let entropy_cause = Bb1Bls12_381ArkworksErrorCause::Entropy {
        member: EntropyIdentifier::Os,
        requested_bytes: 32,
        source: build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::MemberSource(Box::new(
                expected_entropy_member,
            ))),
        }),
    };

    let expected_hashing_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(77),
        });
    let expected_hashing_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_hashing_member),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });
    let hashing_cause = Bb1Bls12_381ArkworksErrorCause::Hashing {
        member: HashingIdentifier::CtMerkle,
        hashing_operation: HashingOperationKind::DigestBytes64,
        source: build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(expected_hashing_member),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        }),
    };

    let expected_kdf_member =
        build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides::default());
    let expected_kdf_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..Default::default()
    });
    let kdf_cause = Bb1Bls12_381ArkworksErrorCause::Kdf {
        member: KdfIdentifier::Kmac256,
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::ParameterSetPublicCoins,
        source: build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::PreEffectFailure),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..Default::default()
        }),
    };

    let decl_inner = Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
        member: HashingIdentifier::CtMerkle,
    };
    let decl_cause = Bb1Bls12_381ArkworksErrorCause::Declaration(decl_inner.clone());

    let kem_decl_inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let kem_decl_cause = Bb1Bls12_381ArkworksErrorCause::KemDeclaration(kem_decl_inner.clone());

    // Act
    let entropy_src = entropy_cause
        .std_error_source()
        .expect("Entropy cause must expose std::error::Error source");
    let hashing_src = hashing_cause
        .std_error_source()
        .expect("Hashing cause must expose std::error::Error source");
    let kdf_src = kdf_cause
        .std_error_source()
        .expect("Kdf cause must expose std::error::Error source");
    let decl_src = decl_cause.std_error_source();
    let kem_decl_src = kem_decl_cause.std_error_source();

    // Assert
    assert_eq!(entropy_cause.entropy_error(), Some(&expected_entropy_error));
    assert!(entropy_cause.hashing_error().is_none());
    assert!(entropy_cause.kdf_error().is_none());
    assert!(entropy_cause.declaration_error().is_none());
    assert!(entropy_cause.kem_declaration_error().is_none());
    assert_eq!(
        entropy_src.downcast_ref::<EntropyError>(),
        Some(&expected_entropy_error)
    );
    assert_eq!(
        entropy_src
            .source()
            .and_then(|nested| nested.downcast_ref::<EntropyDeclarationError>()),
        Some(&expected_entropy_member)
    );

    assert!(hashing_cause.entropy_error().is_none());
    assert_eq!(hashing_cause.hashing_error(), Some(&expected_hashing_error));
    assert!(hashing_cause.kdf_error().is_none());
    assert!(hashing_cause.declaration_error().is_none());
    assert!(hashing_cause.kem_declaration_error().is_none());
    assert_eq!(
        hashing_src.downcast_ref::<HashingError>(),
        Some(&expected_hashing_error)
    );
    assert_eq!(
        hashing_src
            .source()
            .and_then(|nested| nested.downcast_ref::<HashingSyntheticMemberError>()),
        Some(&expected_hashing_member)
    );

    assert!(kdf_cause.entropy_error().is_none());
    assert!(kdf_cause.hashing_error().is_none());
    assert_eq!(kdf_cause.kdf_error(), Some(&expected_kdf_error));
    assert!(kdf_cause.declaration_error().is_none());
    assert!(kdf_cause.kem_declaration_error().is_none());
    assert_eq!(
        kdf_src.downcast_ref::<KdfError>(),
        Some(&expected_kdf_error)
    );
    assert_eq!(
        kdf_src
            .source()
            .and_then(|nested| nested.downcast_ref::<SyntheticKdfMemberError>()),
        Some(&expected_kdf_member)
    );

    assert_eq!(decl_cause.declaration_error(), Some(&decl_inner));
    assert!(decl_cause.kem_declaration_error().is_none());
    assert_eq!(
        decl_src.and_then(|src| src.downcast_ref::<Bb1Bls12_381ArkworksDeclarationError>()),
        Some(&decl_inner)
    );

    assert_eq!(
        kem_decl_cause.kem_declaration_error(),
        Some(&kem_decl_inner)
    );
    assert!(kem_decl_cause.declaration_error().is_none());
    assert_eq!(
        kem_decl_src.and_then(|src| src.downcast_ref::<KemDeclarationError>()),
        Some(&kem_decl_inner)
    );
} // cause_borrows_preserved_inner_errors_and_exposes_std_error_source_chain
