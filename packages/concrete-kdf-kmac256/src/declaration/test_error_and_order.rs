//! Unit tests for `Kmac256DeclarationError` secret-free `Display` rendering, `Error::source` delegation, `Send + Sync + 'static` thread safety, and canonical `Ord` / `BTreeSet` ordering across owned declaration records.

use std::collections::BTreeSet;
use std::error::Error;

use crate::settings::{Kmac256SettingsConstructorParamsOverrides, build_kmac256_settings};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind,
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfKeyInputFormDescriptor,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    build_kdf_member_declaration, build_kdf_plan_params,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::piece_geometry::CounterLayout;

use super::{
    Kmac256DeclarationDepsOverrides, Kmac256DeclarationError, Kmac256DeclarationParamsOverrides,
    Kmac256DeclarationPayloadOverrides, Kmac256DeclarationSuccessReturnOverrides,
    Kmac256StaticDeclarationConstructorParamsOverrides,
    Kmac256ValidateInvocationFormsParamsOverrides, build_kmac256_declaration_deps,
    build_kmac256_declaration_params, build_kmac256_declaration_payload,
    build_kmac256_declaration_success_return, build_kmac256_static_declaration,
    build_kmac256_validated_invocation_forms,
};

fn sample_twelve_direct_declaration_errors() -> [(
    &'static str,
    Kmac256DeclarationError,
    &'static [&'static str],
); 12] {
    [
        (
            "member_mismatch",
            Kmac256DeclarationError::MemberMismatch {
                expected_member: KdfIdentifier::Kmac256,
                actual_member: KdfIdentifier::Blake3Keyed,
            },
            &["kmac256", "blake3_keyed"],
        ),
        (
            "suite_identifier_mismatch",
            Kmac256DeclarationError::SuiteIdentifierMismatch {
                expected_suite_kdf: SuiteKdfIdentifier::Kmac256,
                actual_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
            &["kmac256", "blake3_keyed"],
        ),
        (
            "wrap_suite_mismatch",
            Kmac256DeclarationError::WrapSuiteMismatch {
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            &["kmac256_option_h1", "blake3_keyed_classical"],
        ),
        (
            "unexpected_secondary_key_slot",
            Kmac256DeclarationError::UnexpectedSecondaryKeySlot {
                domain_profile: KdfDomainProfile::PublisherRoot,
                secondary_key_form: KdfKeyInputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::WrappingKey {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    },
                },
            },
            &["publisher_root", "multi_use_secret", "32"],
        ),
        (
            "missing_secondary_key_slot",
            Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            },
            &["q17g_hybrid_kem"],
        ),
        (
            "context_kind_mismatch",
            Kmac256DeclarationError::ContextKindMismatch {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
                expected_context_kind: KdfContextKind::PairwiseSessionTranscript,
                actual_context_kind: KdfContextKind::BoundedPublicTranscript,
            },
            &[
                "pairing_kem_hedge_seed",
                "pairwise_session_transcript",
                "bounded_public_transcript",
            ],
        ),
        (
            "counter_layout_mismatch",
            Kmac256DeclarationError::CounterLayoutMismatch {
                context_layout: CounterLayout::SixtyFourIvSixtyFour,
                output_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            &["aes_ctr_64_iv_64_block", "aes_ctr_96_iv_32_block"],
        ),
        (
            "sidecar_credential_form_mismatch",
            Kmac256DeclarationError::SidecarCredentialFormMismatch {
                primary_key_credential_form: Some(CredentialForm::C12MpCat3Asset),
                context_credential_form: CredentialForm::C12MpCat5Asset,
            },
            &["c12_mp_cat3_asset", "c12_mp_cat5_asset"],
        ),
        (
            "lattice_fo_seed_width_mismatch",
            Kmac256DeclarationError::LatticeFoSeedWidthMismatch {
                expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            &["64", "32"],
        ),
        (
            "dual_kem_half_form_mismatch",
            Kmac256DeclarationError::DualKemHalfFormMismatch {
                primary_credential_form: None,
                secondary_credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            },
            &["none", "boneh_boyen_bls12_381_asset"],
        ),
        (
            "q17g_hybrid_half_width_mismatch",
            Kmac256DeclarationError::Q17gHybridHalfWidthMismatch {
                primary_bytes: KDF_OUTPUT_384_BYTES,
                secondary_bytes: KDF_OUTPUT_256_BYTES,
            },
            &["48", "32"],
        ),
        (
            "inherited_identity_scope_mismatch",
            Kmac256DeclarationError::InheritedIdentityScopeMismatch {
                primary_scope: Some(IdentityScope::Entitlement),
                output_scope: IdentityScope::Asset,
            },
            &["entitlement_scope", "asset_scope"],
        ),
    ]
}

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on all thirteen Kmac256DeclarationError variants renders deterministic secret-free diagnostics from canonical <Identifier>::name() spellings, byte bounds, or inner KdfDeclarationError Display output without Debug variant names.
/// Arrange: all twelve direct Kmac256DeclarationError variants plus PortDeclaration wrapping KeyLengthOutOfBounds { actual_bytes: 8, min_bytes: 16, max_bytes: 1024 }.
/// Act: format each of the thirteen variants through std::fmt::Display.
/// Assert: every formatted string is non-empty, contains its expected canonical snake-case identifier spellings or byte bounds, and omits Debug PascalCase identifier text.
#[test]
fn declaration_error_display_renders_canonical_secret_free_diagnostics_across_all_variants() {
    // Arrange
    let direct_cases = sample_twelve_direct_declaration_errors();
    let inner_port_err = KdfDeclarationError::KeyLengthOutOfBounds {
        actual_bytes: 8,
        min_bytes: 16,
        max_bytes: 1024,
    };
    let port_variant = Kmac256DeclarationError::PortDeclaration(inner_port_err.clone());

    // Act
    let rendered_direct_cases: Vec<_> = direct_cases
        .into_iter()
        .map(|(case_name, err, expected_tokens)| (case_name, err.to_string(), expected_tokens))
        .collect();
    let port_rendered = port_variant.to_string();

    // Assert
    for (case_name, rendered, expected_tokens) in rendered_direct_cases {
        assert!(!rendered.is_empty(), "case {case_name}");
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "case {case_name} missing token {token:?} in {rendered:?}"
            );
        }
        assert!(
            !rendered.contains("Blake3KeyedClassical"),
            "case {case_name} leaked Debug identifier text in {rendered:?}"
        );
        assert!(
            !rendered.contains("SixtyFourIvSixtyFour"),
            "case {case_name} leaked Debug identifier text in {rendered:?}"
        );
    }
    assert!(port_rendered.contains(&inner_port_err.to_string()));
} // declaration_error_display_renders_canonical_secret_free_diagnostics_across_all_variants

/// Covers: CR-05@v2, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE
/// Contract: std::error::Error::source on Kmac256DeclarationError::PortDeclaration returns Some(&inner) recoverable via reference downcasting to KdfDeclarationError.
/// Arrange: Kmac256DeclarationError::PortDeclaration wrapping KdfDeclarationError::OutputWidthBelowMinimum { actual_bytes: 16, min_bytes: 32 }.
/// Act: query Error::source and downcast_ref::<KdfDeclarationError>().
/// Assert: source() is Some and downcasts intact to the exact wrapped KdfDeclarationError value.
#[test]
fn declaration_error_source_delegates_to_inner_port_declaration_error() {
    // Arrange
    let inner = KdfDeclarationError::OutputWidthBelowMinimum {
        actual_bytes: 16,
        min_bytes: 32,
    };
    let err = Kmac256DeclarationError::PortDeclaration(inner.clone());

    // Act
    let source_ref = err
        .source()
        .and_then(|source| source.downcast_ref::<KdfDeclarationError>());

    // Assert
    assert_eq!(source_ref, Some(&inner));
} // declaration_error_source_delegates_to_inner_port_declaration_error

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns None on all twelve direct Kmac256DeclarationError variants, and Kmac256DeclarationError satisfies Send + Sync + 'static.
/// Arrange: all twelve direct Kmac256DeclarationError variants and a Send + Sync + 'static trait-bound witness function.
/// Act: query Error::source on every direct variant.
/// Assert: every direct variant returns None from source() and passes the Send + Sync + 'static check.
#[test]
fn declaration_error_source_is_none_for_all_twelve_direct_variants_and_thread_safe() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<Kmac256DeclarationError>();
    let direct_cases = sample_twelve_direct_declaration_errors();

    // Act
    let source_absences: Vec<_> = direct_cases
        .iter()
        .map(|(case_name, err, _tokens)| (*case_name, err.source().is_none()))
        .collect();

    // Assert
    for (case_name, source_is_none) in source_absences {
        assert!(source_is_none, "case {case_name}");
    }
} // declaration_error_source_is_none_for_all_twelve_direct_variants_and_thread_safe

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-CLOSED-SET-ORDER
/// Contract: derived PartialOrd and Ord on Kmac256StaticDeclaration, Kmac256ValidatedInvocationForms, Kmac256DeclarationDeps, Kmac256DeclarationParams, Kmac256DeclarationPayload, and Kmac256DeclarationSuccessReturn order None before Some(settings), Kmac256 before Blake3Keyed, and lower-wire-code profiles before higher-wire-code profiles deterministically in BTreeSet.
/// Arrange: paired and duplicate instances across all six owned declaration and slot structs.
/// Act: insert each struct's instances in reverse and duplicate order into BTreeSet collections and evaluate Ord comparisons.
/// Assert: every BTreeSet deduplicates duplicates and iterates in strictly ascending canonical field order.
#[test]
fn declaration_owned_records_order_deterministically_under_ord_and_btreeset() {
    // Arrange
    let settings = build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default());
    let static_none =
        build_kmac256_static_declaration(Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(None),
            ..Default::default()
        });
    let static_some =
        build_kmac256_static_declaration(Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(Some(settings)),
            ..Default::default()
        });

    let forms_publisher_root = build_kmac256_validated_invocation_forms(
        Kmac256ValidateInvocationFormsParamsOverrides::default(),
    );
    let forms_asset_seed =
        build_kmac256_validated_invocation_forms(Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    domain_profile: Some(KdfDomainProfile::AssetSeed),
                    output_width: Some(KdfOutputWidthDescriptor::Bits512),
                    target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: KDF_OUTPUT_512_BYTES,
                        },
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let deps_a = build_kmac256_declaration_deps(Kmac256DeclarationDepsOverrides::default());
    let deps_b = build_kmac256_declaration_deps(Kmac256DeclarationDepsOverrides::default());

    let params_kmac =
        build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides::default());
    let params_blake3 = build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
    });

    let payload_none = build_kmac256_declaration_payload(Kmac256DeclarationPayloadOverrides {
        admitted_settings: Some(None),
    });
    let payload_some = build_kmac256_declaration_payload(Kmac256DeclarationPayloadOverrides {
        admitted_settings: Some(Some(settings)),
    });

    let success_none =
        build_kmac256_declaration_success_return(Kmac256DeclarationSuccessReturnOverrides {
            static_declaration: Some(static_none),
            ..Default::default()
        });
    let success_some =
        build_kmac256_declaration_success_return(Kmac256DeclarationSuccessReturnOverrides {
            static_declaration: Some(static_some),
            ..Default::default()
        });
    let success_blake3_port =
        build_kmac256_declaration_success_return(Kmac256DeclarationSuccessReturnOverrides {
            member_declaration: Some(build_kdf_member_declaration(
                KdfMemberDeclarationConstructorParamsOverrides {
                    member: Some(KdfIdentifier::Blake3Keyed),
                    ..Default::default()
                },
            )),
            static_declaration: Some(static_none),
        });
    let _ = PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour;

    // Act
    let static_set: Vec<_> = BTreeSet::from([static_some, static_none, static_some])
        .into_iter()
        .collect();
    let forms_set: Vec<_> = BTreeSet::from([
        forms_asset_seed.clone(),
        forms_publisher_root.clone(),
        forms_asset_seed.clone(),
    ])
    .into_iter()
    .collect();
    let deps_set = BTreeSet::from([deps_a, deps_b]);
    let params_set: Vec<_> = BTreeSet::from([params_blake3, params_kmac, params_blake3])
        .into_iter()
        .collect();
    let payload_set: Vec<_> = BTreeSet::from([payload_some, payload_none, payload_some])
        .into_iter()
        .collect();
    let success_set: Vec<_> = BTreeSet::from([
        success_blake3_port.clone(),
        success_some.clone(),
        success_none.clone(),
        success_some.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert!(static_none < static_some);
    assert_eq!(static_set, vec![static_none, static_some]);
    assert!(forms_publisher_root < forms_asset_seed);
    assert_eq!(forms_set, vec![forms_publisher_root, forms_asset_seed]);
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert!(params_kmac < params_blake3);
    assert_eq!(params_set, vec![params_kmac, params_blake3]);
    assert!(payload_none < payload_some);
    assert_eq!(payload_set, vec![payload_none, payload_some]);
    assert!(success_none < success_some);
    assert!(success_some < success_blake3_port);
    assert_eq!(
        success_set,
        vec![success_none, success_some, success_blake3_port]
    );
} // declaration_owned_records_order_deterministically_under_ord_and_btreeset
