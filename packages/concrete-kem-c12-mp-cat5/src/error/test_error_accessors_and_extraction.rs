//! Unit tests for [`super::C12MpCat5Error`] metadata projections, typed arm accessors, `std::error::Error::source`, nested opaque-source recovery, and consuming move-only inner-family extraction.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingRecoverableDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kdf_port::declaration::KdfDeclarationError;
use kdf_port::error::{
    KdfDisposition, KdfError, KdfErrorConstructorParamsOverrides, KdfUnconsumedInputs,
    KdfUnconsumedInputsOverrides, SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides,
    build_kdf_error, build_kdf_unconsumed_inputs, build_synthetic_kdf_member_error,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemOperation, KemOutputSlot};
use kem_port::error::KemDisposition;
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::{C12MpCat5DeclarationError, C12MpCat5InnerFamily};

use super::{
    C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5ErrorConstructorParamsOverrides,
    C12MpCat5ErrorKind, C12MpCat5ErrorOrigin, C12MpCat5RefusalDetail, build_c12_mp_cat5_error,
    build_c12_mp_cat5_error_constructor_params,
};

/// Covers: CR-08, BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED, BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE
/// Contract: C12MpCat5Error constructed via new, builders, or From projects KemIdentifier::C12MpCat5 and matching arm metadata, returns Some(&expected) exclusively on its matching typed accessor and None on all eight mismatched accessors, and exposes Error::source equal to the whole wrapped error (including nested opaque sources) or None for Refusal.
/// Arrange: nine C12MpCat5Error instances covering every C12MpCat5ErrorOrigin arm paired with independent expected metadata alongside default builder and params-constructed instances.
/// Act: evaluate member_identifier, origin, kind, inner_family, kem_disposition, typed arm accessors, and std::error::Error::source across every instance.
/// Assert: builder and params instances match identically, every arm reports C12MpCat5 and its independent expected kind, inner_family, and kem_disposition, matches solely its own typed accessor with whole-error equality, downcasts nested synthetic member sources on Hashing and Kdf, and exposes Error::source on all eight wrapped errors while returning None on Refusal.
#[test]
fn error_projects_metadata_typed_accessors_and_std_error_source() {
    // Arrange
    let default_built =
        build_c12_mp_cat5_error(C12MpCat5ErrorConstructorParamsOverrides::default());
    let params_built = C12MpCat5Error::from(build_c12_mp_cat5_error_constructor_params(
        C12MpCat5ErrorConstructorParamsOverrides::default(),
    ));
    let expected_decl = C12MpCat5DeclarationError::UnsupportedIdentityScope {
        attempted_scope: IdentityScope::Entitlement,
    };
    let expected_kem_decl = KemDeclarationError::UnknownWireCode {
        domain: kem_port::declaration::KemDeclarationDomain::MemberIdentifier,
        wire_code: 0_u8,
    };
    let expected_entropy_decl = EntropyDeclarationError::ZeroDrawByteLength;
    let expected_hashing_decl = HashingDeclarationError::EmptyCanonicalEncoding;
    let expected_kdf_decl = KdfDeclarationError::EmptyCustomDomainLabel;
    let expected_refusal = C12MpCat5RefusalDetail::AlgebraicInvariant {
        operation: KemOperation::Reissue,
        reason: C12MpCat5AlgebraicReason::CosetInvariantMismatch,
    };
    let cases = [
        (
            "entropy [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    ..EntropyErrorConstructorParamsOverrides::default()
                },
            )),
            C12MpCat5ErrorKind::Entropy,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::PreEffectFailure,
        ),
        (
            "hashing [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides::default(),
            )),
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::ValueRefusal,
        ),
        (
            "kdf [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::ValueRefusal),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfErrorConstructorParamsOverrides::default()
            })),
            C12MpCat5ErrorKind::Kdf,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::ValueRefusal,
        ),
        (
            "declaration [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(expected_decl.clone()),
            C12MpCat5ErrorKind::Declaration,
            None,
            KemDisposition::PreEffectFailure,
        ),
        (
            "kem_declaration [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(expected_kem_decl.clone()),
            C12MpCat5ErrorKind::KemDeclaration,
            None,
            KemDisposition::PreEffectFailure,
        ),
        (
            "entropy_declaration [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(expected_entropy_decl),
            C12MpCat5ErrorKind::EntropyDeclaration,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::PreEffectFailure,
        ),
        (
            "hashing_declaration [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(expected_hashing_decl.clone()),
            C12MpCat5ErrorKind::HashingDeclaration,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::PreEffectFailure,
        ),
        (
            "kdf_declaration [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-WRAPPED]",
            C12MpCat5Error::from(expected_kdf_decl.clone()),
            C12MpCat5ErrorKind::KdfDeclaration,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::PreEffectFailure,
        ),
        (
            "refusal [BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH, BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE]",
            C12MpCat5Error::from(expected_refusal),
            C12MpCat5ErrorKind::Refusal,
            None,
            KemDisposition::ValueRefusal,
        ),
    ];

    let expected_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        ..EntropyErrorConstructorParamsOverrides::default()
    });
    let expected_hashing = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let expected_kdf = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_hashing_synthetic =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides::default());
    let expected_kdf_synthetic =
        build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides::default());

    // Act
    let default_member = default_built.member_identifier();
    let default_kind = default_built.kind();
    let projected: Vec<_> = cases
        .iter()
        .map(|(_, err, ..)| {
            let presence = [
                err.entropy_error().is_some(),
                err.hashing_error().is_some(),
                err.kdf_error().is_some(),
                err.declaration_error().is_some(),
                err.kem_declaration_error().is_some(),
                err.entropy_declaration_error().is_some(),
                err.hashing_declaration_error().is_some(),
                err.kdf_declaration_error().is_some(),
                err.refusal_detail().is_some(),
            ];
            (
                err.member_identifier(),
                err.kind(),
                err.inner_family(),
                err.kem_disposition(),
                presence.iter().filter(|flag| **flag).count(),
            )
        })
        .collect();

    // Assert
    assert_eq!(default_built, params_built);
    assert_eq!(default_built.origin(), params_built.origin());
    assert_eq!(default_member, KemIdentifier::C12MpCat5);
    assert_eq!(default_kind, C12MpCat5ErrorKind::Refusal);

    for (
        (case_name, err, expected_kind, expected_family, expected_disp),
        (member, kind, family, disp, active_accessors),
    ) in cases.iter().zip(projected)
    {
        assert_eq!(member, KemIdentifier::C12MpCat5, "{case_name}");
        assert_eq!(kind, *expected_kind, "{case_name}");
        assert_eq!(family, *expected_family, "{case_name}");
        assert_eq!(disp, *expected_disp, "{case_name}");
        assert_eq!(active_accessors, 1, "{case_name}");

        match expected_kind {
            C12MpCat5ErrorKind::Entropy => {
                assert_eq!(err.entropy_error(), Some(&expected_entropy), "{case_name}");
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<EntropyError>()),
                    Some(&expected_entropy),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::Hashing => {
                assert_eq!(err.hashing_error(), Some(&expected_hashing), "{case_name}");
                assert_eq!(
                    err.hashing_error()
                        .and_then(|h| h.downcast_member_source::<HashingSyntheticMemberError>()),
                    Some(&expected_hashing_synthetic),
                    "{case_name}"
                );
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<HashingError>()),
                    Some(&expected_hashing),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::Kdf => {
                assert_eq!(err.kdf_error(), Some(&expected_kdf), "{case_name}");
                assert_eq!(
                    err.kdf_error()
                        .and_then(|k| k.downcast_member_source::<SyntheticKdfMemberError>()),
                    Some(&expected_kdf_synthetic),
                    "{case_name}"
                );
                assert_eq!(
                    err.source().and_then(|src| src.downcast_ref::<KdfError>()),
                    Some(&expected_kdf),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::Declaration => {
                assert_eq!(err.declaration_error(), Some(&expected_decl), "{case_name}");
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<C12MpCat5DeclarationError>()),
                    Some(&expected_decl),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::KemDeclaration => {
                assert_eq!(
                    err.kem_declaration_error(),
                    Some(&expected_kem_decl),
                    "{case_name}"
                );
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<KemDeclarationError>()),
                    Some(&expected_kem_decl),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::EntropyDeclaration => {
                assert_eq!(
                    err.entropy_declaration_error(),
                    Some(&expected_entropy_decl),
                    "{case_name}"
                );
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>()),
                    Some(&expected_entropy_decl),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::HashingDeclaration => {
                assert_eq!(
                    err.hashing_declaration_error(),
                    Some(&expected_hashing_decl),
                    "{case_name}"
                );
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<HashingDeclarationError>()),
                    Some(&expected_hashing_decl),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::KdfDeclaration => {
                assert_eq!(
                    err.kdf_declaration_error(),
                    Some(&expected_kdf_decl),
                    "{case_name}"
                );
                assert_eq!(
                    err.source()
                        .and_then(|src| src.downcast_ref::<KdfDeclarationError>()),
                    Some(&expected_kdf_decl),
                    "{case_name}"
                );
            }
            C12MpCat5ErrorKind::Refusal => {
                assert_eq!(err.refusal_detail(), Some(expected_refusal), "{case_name}");
                assert!(err.source().is_none(), "{case_name}");
            }
        }
    }
} // error_projects_metadata_typed_accessors_and_std_error_source

/// Covers: CR-08, BRANCH-ERROR-EXTRACT-INNER-FAMILY-MATCH, BRANCH-ERROR-EXTRACT-INNER-FAMILY-MISMATCH-PRESERVES-ERROR
/// Contract: into_origin moves the inner origin out, while try_into_entropy_error, try_into_hashing_error, and try_into_kdf_error return Ok(inner) on match and Err(self) preserving move-only custody without dropping on mismatch.
/// Arrange: Entropy, Hashing (carrying a move-only SingleUseWrapper), Kdf (carrying a move-only KdfUnconsumedInputs), and Refusal C12MpCat5Error values.
/// Act: probe mismatched extractors first to verify Err(self) preservation, then extract the matching inner family error by move and decompose Refusal via into_origin.
/// Assert: every mismatched probe returns Err(self) intact, every extracted inner error equals its whole expected error with nested opaque sources matching HashingSyntheticMemberError and SyntheticKdfMemberError, moved single-use wrappers equal their expected constant-time fixtures, and into_origin returns the exact Refusal origin.
#[test]
fn error_extracts_inner_family_errors_by_move_and_preserves_custody_on_mismatch() {
    // Arrange
    let entropy_err = C12MpCat5Error::from(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            ..EntropyErrorConstructorParamsOverrides::default()
        },
    ));
    let hashing_single_use =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let hashing_err = C12MpCat5Error::from(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: vec![hashing_single_use],
            }),
        },
    ));
    let kdf_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let kdf_err = C12MpCat5Error::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        unconsumed_inputs: Some(kdf_unconsumed),
        ..KdfErrorConstructorParamsOverrides::default()
    }));
    let refusal_detail = C12MpCat5RefusalDetail::OutputProductEncoding {
        operation: KemOperation::Setup,
        slot: KemOutputSlot::ParameterSet,
    };
    let refusal_err = C12MpCat5Error::from(refusal_detail);

    // Act
    let entropy_after_mismatch = entropy_err
        .try_into_hashing_error()
        .expect_err("entropy error must reject hashing extraction")
        .try_into_kdf_error()
        .expect_err("entropy error must reject kdf extraction");
    let extracted_entropy = entropy_after_mismatch
        .try_into_entropy_error()
        .expect("entropy error must extract EntropyError");

    let hashing_after_mismatch = hashing_err
        .try_into_entropy_error()
        .expect_err("hashing error must reject entropy extraction")
        .try_into_kdf_error()
        .expect_err("hashing error must reject kdf extraction");
    let extracted_hashing = hashing_after_mismatch
        .try_into_hashing_error()
        .expect("hashing error must extract HashingError");

    let kdf_after_mismatch = kdf_err
        .try_into_entropy_error()
        .expect_err("kdf error must reject entropy extraction")
        .try_into_hashing_error()
        .expect_err("kdf error must reject hashing extraction");
    let extracted_kdf = kdf_after_mismatch
        .try_into_kdf_error()
        .expect("kdf error must extract KdfError");

    let refusal_after_mismatch = refusal_err
        .try_into_entropy_error()
        .expect_err("refusal error must reject entropy extraction")
        .try_into_hashing_error()
        .expect_err("refusal error must reject hashing extraction")
        .try_into_kdf_error()
        .expect_err("refusal error must reject kdf extraction");
    let extracted_origin = refusal_after_mismatch.into_origin();

    // Assert
    assert_eq!(
        extracted_entropy,
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            ..EntropyErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        extracted_hashing,
        build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )],
            }),
        })
    );
    assert_eq!(
        extracted_hashing.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&build_hashing_synthetic_member_error(
            HashingSyntheticMemberErrorOverrides::default(),
        ))
    );
    assert_eq!(
        extracted_hashing.into_unconsumed_single_use_inputs(),
        vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]
    );
    assert_eq!(
        extracted_kdf,
        build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::PreEffectFailure),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(
                KdfUnconsumedInputsOverrides::default(),
            )),
            ..KdfErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        extracted_kdf.downcast_member_source::<SyntheticKdfMemberError>(),
        Some(&build_synthetic_kdf_member_error(
            SyntheticKdfMemberErrorOverrides::default(),
        ))
    );
    assert_eq!(
        extracted_kdf.into_unconsumed_inputs(),
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
    );
    assert_eq!(
        extracted_origin,
        C12MpCat5ErrorOrigin::Refusal(refusal_detail)
    );
} // error_extracts_inner_family_errors_by_move_and_preserves_custody_on_mismatch
