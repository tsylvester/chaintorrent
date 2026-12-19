//! Unit tests for [`super::C12MpCat5ErrorOrigin`] wrapping projections and secret-free `Display` and `PartialEq` across [`super::C12MpCat5ErrorOrigin`] and [`super::C12MpCat5Error`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kdf_port::declaration::{
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
};
use kdf_port::error::{
    KdfDisposition, KdfErrorConstructorParamsOverrides, KdfUnconsumedInputs,
    KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput, build_kdf_error,
    build_kdf_unconsumed_inputs,
};
use kem_port::declaration::{KemDeclarationError, KemInputSlot, KemOperation};
use kem_port::error::KemDisposition;
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::{C12MpCat5DeclarationError, C12MpCat5InnerFamily};

use super::{
    C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5ErrorConstructorParamsOverrides,
    C12MpCat5ErrorKind, C12MpCat5ErrorOrigin, C12MpCat5RefusalDetail, build_c12_mp_cat5_error,
    build_c12_mp_cat5_error_constructor_params,
};

/// Covers: CR-08, BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS
/// Contract: converting EntropyError, HashingError, or KdfError into C12MpCat5ErrorOrigin preserves each error unchanged, projects Entropy/Hashing/Kdf kind and C12MpCat5InnerFamily, and maps all four inner dispositions 1-to-1 onto KemDisposition.
/// Arrange: direct builder fixtures for EntropyError, HashingError, and KdfError spanning all four dispositions paired with their expected C12MpCat5ErrorKind, C12MpCat5InnerFamily, and KemDisposition.
/// Act: wrap each inner family error via C12MpCat5ErrorOrigin::from and evaluate kind(), inner_family(), and kem_disposition().
/// Assert: kind, inner_family, and 1-to-1 mapped KemDisposition match across all twelve (family, disposition) cases.
#[test]
fn origin_wraps_inner_family_errors_with_one_to_one_disposition_mapping() {
    // Arrange
    let cases = [
        (
            "entropy_value_refusal [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    ..EntropyErrorConstructorParamsOverrides::default()
                },
            )),
            C12MpCat5ErrorKind::Entropy,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::ValueRefusal,
        ),
        (
            "entropy_pre_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_entropy_error(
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
            "entropy_settled_post_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::SettledPostEffectFailure),
                    ..EntropyErrorConstructorParamsOverrides::default()
                },
            )),
            C12MpCat5ErrorKind::Entropy,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::SettledPostEffectFailure,
        ),
        (
            "entropy_ambiguous_in_flight [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                    ..EntropyErrorConstructorParamsOverrides::default()
                },
            )),
            C12MpCat5ErrorKind::Entropy,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::AmbiguousInFlightFailure,
        ),
        (
            "hashing_value_refusal [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides::default(),
                        )),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                },
            )),
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::ValueRefusal,
        ),
        (
            "hashing_pre_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides::default(),
                        )),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                },
            )),
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::PreEffectFailure,
        ),
        (
            "hashing_settled_post_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PostCustodyMember {
                        disposition: HashingPostCustodyDisposition::SettledPostEffect,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides::default(),
                        )),
                    }),
                },
            )),
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::SettledPostEffectFailure,
        ),
        (
            "hashing_ambiguous_in_flight [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PostCustodyMember {
                        disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides::default(),
                        )),
                    }),
                },
            )),
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::AmbiguousInFlightFailure,
        ),
        (
            "kdf_value_refusal [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::ValueRefusal),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfErrorConstructorParamsOverrides::default()
            })),
            C12MpCat5ErrorKind::Kdf,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::ValueRefusal,
        ),
        (
            "kdf_pre_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::PreEffectFailure),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfErrorConstructorParamsOverrides::default()
            })),
            C12MpCat5ErrorKind::Kdf,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::PreEffectFailure,
        ),
        (
            "kdf_settled_post_effect [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::SettledPostEffectFailure),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfErrorConstructorParamsOverrides::default()
            })),
            C12MpCat5ErrorKind::Kdf,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::SettledPostEffectFailure,
        ),
        (
            "kdf_ambiguous_in_flight [BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS]",
            C12MpCat5ErrorOrigin::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::AmbiguousInFlightFailure),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfErrorConstructorParamsOverrides::default()
            })),
            C12MpCat5ErrorKind::Kdf,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(case_name, origin, ..)| {
            (
                *case_name,
                origin.kind(),
                origin.inner_family(),
                origin.kem_disposition(),
            )
        })
        .collect();

    // Assert
    for ((case_name, _, expected_kind, expected_family, expected_disp), (_, kind, family, disp)) in
        cases.iter().zip(actual)
    {
        assert_eq!(kind, *expected_kind, "{case_name}");
        assert_eq!(family, *expected_family, "{case_name}");
        assert_eq!(disp, *expected_disp, "{case_name}");
    }
} // origin_wraps_inner_family_errors_with_one_to_one_disposition_mapping

/// Covers: CR-08, BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS, BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL
/// Contract: all five declaration/framing errors convert into C12MpCat5ErrorOrigin with PreEffectFailure disposition and delegated inner_family, while C12MpCat5RefusalDetail wraps into Refusal delegating both inner_family and kem_disposition to the detail.
/// Arrange: all five declaration error variants plus KEM-local ValueRefusal and inner-collaborator PreEffectFailure C12MpCat5RefusalDetail values.
/// Act: wrap each into C12MpCat5ErrorOrigin via From and evaluate kind(), inner_family(), and kem_disposition().
/// Assert: declaration origins project their exact kinds, expected inner families, and PreEffectFailure; Refusal origins project C12MpCat5ErrorKind::Refusal and delegate inner_family and kem_disposition to detail.
#[test]
fn origin_wraps_declaration_errors_and_refusal_details_with_exact_projections() {
    // Arrange
    let cases = [
        (
            "declaration [BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS]",
            C12MpCat5ErrorOrigin::from(C12MpCat5DeclarationError::UnsupportedIdentityScope {
                attempted_scope: IdentityScope::Entitlement,
            }),
            C12MpCat5ErrorKind::Declaration,
            None,
            KemDisposition::PreEffectFailure,
        ),
        (
            "kem_declaration [BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS]",
            C12MpCat5ErrorOrigin::from(KemDeclarationError::UnknownWireCode {
                domain: kem_port::declaration::KemDeclarationDomain::MemberIdentifier,
                wire_code: 0_u8,
            }),
            C12MpCat5ErrorKind::KemDeclaration,
            None,
            KemDisposition::PreEffectFailure,
        ),
        (
            "entropy_declaration [BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS]",
            C12MpCat5ErrorOrigin::from(EntropyDeclarationError::ZeroDrawByteLength),
            C12MpCat5ErrorKind::EntropyDeclaration,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::PreEffectFailure,
        ),
        (
            "hashing_declaration [BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS]",
            C12MpCat5ErrorOrigin::from(HashingDeclarationError::EmptyCanonicalEncoding),
            C12MpCat5ErrorKind::HashingDeclaration,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::PreEffectFailure,
        ),
        (
            "kdf_declaration [BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS]",
            C12MpCat5ErrorOrigin::from(KdfDeclarationError::EmptyCustomDomainLabel),
            C12MpCat5ErrorKind::KdfDeclaration,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::PreEffectFailure,
        ),
        (
            "refusal_input_receipt [BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL]",
            C12MpCat5ErrorOrigin::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation: KemOperation::Issue,
                slot: KemInputSlot::ParameterSet,
            }),
            C12MpCat5ErrorKind::Refusal,
            None,
            KemDisposition::ValueRefusal,
        ),
        (
            "refusal_entropy_width [BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL]",
            C12MpCat5ErrorOrigin::from(C12MpCat5RefusalDetail::EntropyOutputWidth {
                member: EntropyIdentifier::Os,
                expected_bytes: 32,
                actual_bytes: 16,
            }),
            C12MpCat5ErrorKind::Refusal,
            Some(C12MpCat5InnerFamily::Entropy),
            KemDisposition::PreEffectFailure,
        ),
        (
            "refusal_hashing_form [BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL]",
            C12MpCat5ErrorOrigin::from(C12MpCat5RefusalDetail::HashingOutputForm {
                member: HashingIdentifier::CtMerkle,
                expected_operation: HashingOperationKind::DigestBytes64,
                expected_bytes: 64,
                actual_bytes: 32,
            }),
            C12MpCat5ErrorKind::Refusal,
            Some(C12MpCat5InnerFamily::Hashing),
            KemDisposition::PreEffectFailure,
        ),
        (
            "refusal_kdf_form [BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL]",
            C12MpCat5ErrorOrigin::from(C12MpCat5RefusalDetail::KdfOutputForm {
                member: KdfIdentifier::Kmac256,
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                expected_bytes: 64,
                actual_bytes: 32,
            }),
            C12MpCat5ErrorKind::Refusal,
            Some(C12MpCat5InnerFamily::Kdf),
            KemDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(case_name, origin, ..)| {
            (
                *case_name,
                origin.kind(),
                origin.inner_family(),
                origin.kem_disposition(),
            )
        })
        .collect();

    // Assert
    for ((case_name, _, expected_kind, expected_family, expected_disp), (_, kind, family, disp)) in
        cases.iter().zip(actual)
    {
        assert_eq!(kind, *expected_kind, "{case_name}");
        assert_eq!(family, *expected_family, "{case_name}");
        assert_eq!(disp, *expected_disp, "{case_name}");
    }
} // origin_wraps_declaration_errors_and_refusal_details_with_exact_projections

/// Covers: CR-08, BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY, BRANCH-ERROR-EQUALITY
/// Contract: Display on C12MpCat5ErrorOrigin delegates directly to all nine carried error/detail arms without leaking secret bytes from single-use wrappers, Display on C12MpCat5Error formats "<member>: <kind>: <origin>", and PartialEq compares arm discriminants and carried values across all configurations.
/// Arrange: all nine C12MpCat5ErrorOrigin arms (including secret canary material wrapped inside HashingError and KdfError single-use inputs) alongside equal and distinct C12MpCat5Error and C12MpCat5ErrorConstructorParams values.
/// Act: format every origin and error arm via Display and compare equal and unequal C12MpCat5Error, C12MpCat5ErrorConstructorParams, and C12MpCat5ErrorOrigin pairs.
/// Assert: every arm's origin Display is non-empty and equals its carried error/detail Display, every error Display equals "<member>: <kind>: <expected_inner>", Hashing and Kdf Displays omit raw secret canary bytes, and PartialEq returns true exclusively for matching arms with equal payloads.
#[test]
fn origin_and_error_display_are_secret_free_and_equality_compares_arms_and_payloads() {
    // Arrange
    let canary_bytes = b"CANARY_SECRET_KEM_ERROR_MATERIAL";
    let canary_text = "CANARY_SECRET_KEM_ERROR_MATERIAL";
    let entropy_inner = build_entropy_error(EntropyErrorConstructorParamsOverrides::default());
    let expected_entropy_display = entropy_inner.to_string();
    let entropy_err = C12MpCat5Error::from(entropy_inner);

    let hashing_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: canary_bytes.len(),
        }),
        secret_bytes: Some(canary_bytes.to_vec()),
    });
    let hashing_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: hashing_secret.form_descriptor(),
        }),
        material: Some(SingleUseMaterial::Secret(hashing_secret)),
    });
    let hashing_inner = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides::default(),
            )),
            unconsumed_single_use_inputs: vec![hashing_wrapper],
        }),
    });
    let expected_hashing_display = hashing_inner.to_string();
    let hashing_err = C12MpCat5Error::from(hashing_inner);

    let kdf_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: canary_bytes.len(),
        }),
        secret_bytes: Some(canary_bytes.to_vec()),
    });
    let kdf_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: kdf_secret.form_descriptor(),
        }),
        material: Some(SingleUseMaterial::Secret(kdf_secret)),
    });
    let kdf_inner = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(kdf_wrapper))),
            secondary_key: Some(None),
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_kdf_display = kdf_inner.to_string();
    let kdf_err = C12MpCat5Error::from(kdf_inner);

    let decl_inner = C12MpCat5DeclarationError::UnsupportedIdentityScope {
        attempted_scope: IdentityScope::Entitlement,
    };
    let expected_decl_display = decl_inner.to_string();
    let kem_decl_inner = KemDeclarationError::UnknownWireCode {
        domain: kem_port::declaration::KemDeclarationDomain::MemberIdentifier,
        wire_code: 0_u8,
    };
    let expected_kem_decl_display = kem_decl_inner.to_string();
    let entropy_decl_inner = EntropyDeclarationError::ZeroDrawByteLength;
    let expected_entropy_decl_display = entropy_decl_inner.to_string();
    let hashing_decl_inner = HashingDeclarationError::EmptyCanonicalEncoding;
    let expected_hashing_decl_display = hashing_decl_inner.to_string();
    let kdf_decl_inner = KdfDeclarationError::EmptyCustomDomainLabel;
    let expected_kdf_decl_display = kdf_decl_inner.to_string();

    let refusal_a = build_c12_mp_cat5_error(C12MpCat5ErrorConstructorParamsOverrides::default());
    let refusal_b = build_c12_mp_cat5_error(C12MpCat5ErrorConstructorParamsOverrides::default());
    let params_a = build_c12_mp_cat5_error_constructor_params(
        C12MpCat5ErrorConstructorParamsOverrides::default(),
    );
    let params_b = build_c12_mp_cat5_error_constructor_params(
        C12MpCat5ErrorConstructorParamsOverrides::default(),
    );
    let params_other =
        build_c12_mp_cat5_error_constructor_params(C12MpCat5ErrorConstructorParamsOverrides {
            origin: Some(C12MpCat5ErrorOrigin::Refusal(
                C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: KemOperation::Setup,
                    reason: C12MpCat5AlgebraicReason::TrapdoorGeneration,
                },
            )),
        });
    let refusal_other = C12MpCat5Error::from(C12MpCat5ErrorOrigin::Refusal(
        C12MpCat5RefusalDetail::AlgebraicInvariant {
            operation: KemOperation::Setup,
            reason: C12MpCat5AlgebraicReason::TrapdoorGeneration,
        },
    ));

    let display_cases = [
        (
            "entropy [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            entropy_err,
            C12MpCat5ErrorKind::Entropy,
            expected_entropy_display,
        ),
        (
            "declaration [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            C12MpCat5Error::from(decl_inner),
            C12MpCat5ErrorKind::Declaration,
            expected_decl_display,
        ),
        (
            "kem_declaration [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            C12MpCat5Error::from(kem_decl_inner),
            C12MpCat5ErrorKind::KemDeclaration,
            expected_kem_decl_display,
        ),
        (
            "entropy_declaration [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            C12MpCat5Error::from(entropy_decl_inner),
            C12MpCat5ErrorKind::EntropyDeclaration,
            expected_entropy_decl_display,
        ),
        (
            "hashing_declaration [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            C12MpCat5Error::from(hashing_decl_inner),
            C12MpCat5ErrorKind::HashingDeclaration,
            expected_hashing_decl_display,
        ),
        (
            "kdf_declaration [BRANCH-ORIGIN-SECRET-FREE-DISPLAY, BRANCH-ERROR-SECRET-FREE-DISPLAY]",
            C12MpCat5Error::from(kdf_decl_inner),
            C12MpCat5ErrorKind::KdfDeclaration,
            expected_kdf_decl_display,
        ),
    ];

    // Act
    let hashing_origin_display = hashing_err.origin().to_string();
    let hashing_error_display = hashing_err.to_string();
    let kdf_origin_display = kdf_err.origin().to_string();
    let kdf_error_display = kdf_err.to_string();
    let refusal_origin_display = refusal_a.origin().to_string();
    let refusal_display = refusal_a.to_string();
    let rendered_cases: Vec<_> = display_cases
        .iter()
        .map(|(case_name, err, ..)| (*case_name, err.origin().to_string(), err.to_string()))
        .collect();

    // Assert
    assert!(!expected_hashing_display.is_empty());
    assert_eq!(hashing_origin_display, expected_hashing_display);
    assert_eq!(
        hashing_error_display,
        format!("c12_mp_cat5: hashing: {expected_hashing_display}")
    );
    assert!(!expected_kdf_display.is_empty());
    assert_eq!(kdf_origin_display, expected_kdf_display);
    assert_eq!(
        kdf_error_display,
        format!("c12_mp_cat5: kdf: {expected_kdf_display}")
    );
    assert_eq!(
        refusal_origin_display,
        "input_product_receipt: operation=issue slot=parameter_set"
    );
    assert_eq!(
        refusal_display,
        "c12_mp_cat5: refusal: input_product_receipt: operation=issue slot=parameter_set"
    );
    for ((case_name, _, expected_kind, expected_inner), (_, origin_text, error_text)) in
        display_cases.iter().zip(rendered_cases)
    {
        assert!(!expected_inner.is_empty(), "{case_name}");
        assert_eq!(origin_text, *expected_inner, "{case_name}");
        assert_eq!(
            error_text,
            format!("c12_mp_cat5: {}: {expected_inner}", expected_kind.name()),
            "{case_name}"
        );
    }
    assert!(!hashing_origin_display.contains(canary_text));
    assert!(!hashing_error_display.contains(canary_text));
    assert!(!kdf_origin_display.contains(canary_text));
    assert!(!kdf_error_display.contains(canary_text));
    assert_eq!(params_a, params_b);
    assert_ne!(params_a, params_other);
    assert_eq!(refusal_a, refusal_b);
    assert_eq!(refusal_a.origin(), refusal_b.origin());
    assert_ne!(refusal_a, refusal_other);
    assert_ne!(refusal_a, hashing_err);
} // origin_and_error_display_are_secret_free_and_equality_compares_arms_and_payloads
