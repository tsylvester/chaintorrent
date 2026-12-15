//! Unit tests for `<Product>::keyed_digest`, form-descriptor-only `Debug`/`Display` rendering, and secret-free `CapsuleAndKeyFormsError`/`*CommitError` `Display` and typed `Error::source` downcasting.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::credential_forms::{
    CredentialForm, CredentialFormsDomain, CredentialFormsError, IdentityScope,
};
use crate::deployment_identity::DeploymentIdentityError;
use crate::piece_geometry::{CounterLayout, PieceGeometryError};

use super::keyed_digest::{
    checked_public_chunk_dimensions, checked_public_transcript_dimensions,
    checked_secret_transcript_dimensions,
};
use super::mock::{wrap_derived_key_bytes, wrap_piece_group_key_bytes};
use super::{
    C12MpCapsuleMaterialViewOverrides, CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsError,
    CapsuleFormDescriptor, CapsuleProductConstructorParamsOverrides,
    CapsulePublicKeyedDigestParamsOverrides, CapsuleSecretKeyedDigestParamsOverrides, CapsuleView,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    EncapsulatedKeyViewOverrides, MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, SidecarEntryFormDescriptor,
    SidecarEntryProductConstructorParamsOverrides, SidecarEntryViewOverrides,
    SidecarWrapSuiteIdentifier, SingleUseEncapsulatedKeyCommitErrorOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyCommitErrorOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_c12_mp_capsule_material_view,
    build_capsule_product, build_capsule_public_keyed_digest_params,
    build_capsule_secret_keyed_digest_params, build_encapsulated_key_product,
    build_encapsulated_key_view, build_piece_group_key_product, build_piece_group_key_view,
    build_sidecar_entry_product, build_sidecar_entry_view,
    build_single_use_encapsulated_key_commit_error, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_commit_error, build_single_use_piece_group_key_product,
    build_wrapped_piece_group_key_product,
};

/// Covers: CR-07@v2, XA-01@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL@v2, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2
/// Contract: keyed_digest across all seven product wrappers refuses context > MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES, refuses overflowing transcript or chunk dimensions via checked u32::try_from and usize::checked_add, propagates SecretWrapper/SingleUseWrapper key-bound refusals, folds multi-chunk public CapsuleProduct and SidecarEntryProduct encodings > 32_768 B, and produces seven mutually distinct deterministic 64-byte KMAC256 digests.
/// Arrange: built SecretWrapper, all seven product wrappers (plus 70_000B multi-chunk C12MpCat5Asset CapsuleProduct and SidecarEntryProduct pairs differing in chunk 2), overflowing transcript/chunk dimensions, exact 32_768B and oversized 32_769B contexts, and empty/oversized digest keys.
/// Act: evaluate checked transcript/chunk dimension helpers on overflowing dimensions and invoke keyed_digest across oversized contexts, empty/oversized keys, multi-chunk public products, and all seven product wrappers.
/// Assert: overflowing dimensions return DigestTranscriptLengthOverflow, 32_769B context returns DigestContextExceedsMaximum, empty/1025B keys return SecretWrapper/SingleUseWrapper errors unchanged, multi-chunk encodings fold deterministically and change when a byte in chunk 2 changes, and all seven product wrappers emit 7 mutually distinct 64-byte digests.
#[test]
fn product_keyed_digest_enforces_bounds_overflow_folds_large_encodings_and_separates_all_seven_products()
 {
    // Arrange
    let over_ctx_len = MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES.saturating_add(1);
    let over_key_len = MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let capsule = build_capsule_product(CapsuleProductConstructorParamsOverrides::default());
    let enc_key =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides::default());
    let su_enc_key = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
    );
    let pgk =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides::default());
    let su_pgk = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let wrapped_pgk = build_wrapped_piece_group_key_product(
        WrappedPieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let sidecar =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides::default());

    let large_cap_a = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
        view: Some(CapsuleView::C12MpCat5Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                c_a_bytes: Some(vec![0x31_u8; 70_000]),
                ..C12MpCapsuleMaterialViewOverrides::default()
            }),
        )),
    });
    let mut altered_c_a = vec![0x31_u8; 70_000];
    altered_c_a[69_999] = 0x32;
    let large_cap_b = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
        view: Some(CapsuleView::C12MpCat5Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                c_a_bytes: Some(altered_c_a),
                ..C12MpCapsuleMaterialViewOverrides::default()
            }),
        )),
    });
    let large_sidecar =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                capsule: Some(CapsuleView::C12MpCat5Asset(
                    build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                        c_a_bytes: Some(vec![0x31_u8; 70_000]),
                        ..C12MpCapsuleMaterialViewOverrides::default()
                    }),
                )),
                ..SidecarEntryViewOverrides::default()
            })),
        });

    let valid_key = b"capsule-and-key-forms-kmac-key";
    let valid_ctx = b"stage-idempotency-ctx";
    let max_ctx = vec![0xAB_u8; MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; over_ctx_len];
    let over_key = vec![0xCD_u8; over_key_len];

    // Act
    let secret_overflow_err = checked_secret_transcript_dimensions(16, usize::MAX);
    let public_overflow_err = checked_public_transcript_dimensions(usize::MAX, 64);
    let chunk_overflow_err = checked_public_chunk_dimensions(16, 128, usize::MAX, 32);

    let pub_over_ctx = capsule.keyed_digest(build_capsule_public_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        CapsulePublicKeyedDigestParamsOverrides,
    ));
    let sec_over_ctx = su_pgk.keyed_digest(build_capsule_secret_keyed_digest_params(
        valid_key,
        &over_ctx,
        CapsuleSecretKeyedDigestParamsOverrides,
    ));
    let pub_empty_key = wrapped_pgk.keyed_digest(build_capsule_public_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        CapsulePublicKeyedDigestParamsOverrides,
    ));
    let sec_empty_key = enc_key.keyed_digest(build_capsule_secret_keyed_digest_params(
        b"",
        valid_ctx,
        CapsuleSecretKeyedDigestParamsOverrides,
    ));
    let su_over_key = su_enc_key.keyed_digest(build_capsule_secret_keyed_digest_params(
        &over_key,
        valid_ctx,
        CapsuleSecretKeyedDigestParamsOverrides,
    ));

    let max_ctx_digest = su_pgk
        .keyed_digest(build_capsule_secret_keyed_digest_params(
            valid_key,
            &max_ctx,
            CapsuleSecretKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let pub_params = build_capsule_public_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        CapsulePublicKeyedDigestParamsOverrides,
    );
    let sec_params = build_capsule_secret_keyed_digest_params(
        valid_key,
        valid_ctx,
        CapsuleSecretKeyedDigestParamsOverrides,
    );

    let d_cap = capsule.keyed_digest(pub_params).expect("capsule digest");
    let d_ek = enc_key.keyed_digest(sec_params).expect("ek digest");
    let d_su_ek = su_enc_key.keyed_digest(sec_params).expect("su ek digest");
    let d_pgk = pgk.keyed_digest(sec_params).expect("pgk digest");
    let d_su_pgk = su_pgk.keyed_digest(sec_params).expect("su pgk digest");
    let d_wrapped = wrapped_pgk
        .keyed_digest(pub_params)
        .expect("wrapped digest");
    let d_sidecar = sidecar.keyed_digest(pub_params).expect("sidecar digest");

    let d_large_a1 = large_cap_a.keyed_digest(pub_params).expect("large cap a1");
    let d_large_a2 = large_cap_a.keyed_digest(pub_params).expect("large cap a2");
    let d_large_b = large_cap_b.keyed_digest(pub_params).expect("large cap b");
    let d_large_sidecar = large_sidecar
        .keyed_digest(pub_params)
        .expect("large sidecar");

    // Assert
    assert_eq!(
        secret_overflow_err,
        Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        })
    );
    assert_eq!(
        public_overflow_err,
        Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 64,
        })
    );
    assert_eq!(
        chunk_overflow_err,
        Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: 128,
        })
    );
    assert_eq!(
        pub_over_ctx,
        Err(CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: over_ctx_len,
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        sec_over_ctx,
        Err(CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: over_ctx_len,
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        pub_empty_key,
        Err(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        sec_empty_key,
        Err(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        su_over_key,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: over_key_len,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            })
        ))
    );
    assert_eq!(max_ctx_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_large_a1, d_large_a2);
    assert_ne!(d_large_a1, d_large_b);
    assert_ne!(d_large_a1, d_large_sidecar);

    let all_seven: BTreeSet<_> = [d_cap, d_ek, d_su_ek, d_pgk, d_su_pgk, d_wrapped, d_sidecar]
        .into_iter()
        .collect();
    assert_eq!(all_seven.len(), 7);
} // product_keyed_digest_enforces_bounds_overflow_folds_large_encodings_and_separates_all_seven_products

/// Covers: CR-07@v2, BRANCH-SECRET-PRODUCT-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: Debug and Display across EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct, PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct, and both *CommitError types render form descriptors and non-secret reasons alone with zero raw secret bytes, *CommitError::reason() and Error::source() borrow &CapsuleAndKeyFormsError, and CapsuleAndKeyFormsError exposes typed callee errors via Error::source() and None for all 25 direct variants.
/// Arrange: b"SENTINEL_SECRET_32_BYTES_PAYLOAD" ASCII sentinel secret bytes inside all four secret products (ek, su_ek, pgk, su_pgk) and inside both *CommitError unconsumed wrappers (ek_commit_err, pgk_commit_err), plus all 31 CapsuleAndKeyFormsError variants (6 callee-error variants and 25 direct variants).
/// Act: format all four secret products and both *CommitError instances via Debug and Display, inspect reason() and downcast Error::source() on both *CommitError instances, format all 31 CapsuleAndKeyFormsError variants via Display, and downcast Error::source() across all 31 CapsuleAndKeyFormsError variants.
/// Assert: every rendered Debug/Display string omits "SENTINEL_SECRET" and names only canonical descriptors/reasons, reason() and Error::source() downcasts equal the whole expected CapsuleAndKeyFormsError on both *CommitError instances, Error::source() downcasts equal the whole expected inner error across all 6 callee-error variants, and all 25 direct variants return None with non-empty secret-free Display text.
#[test]
fn secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources() {
    // Arrange
    let sentinel = b"SENTINEL_SECRET_32_BYTES_PAYLOAD";
    let sentinel_ek_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: None,
        key_material: Some(wrap_derived_key_bytes(sentinel.repeat(2))),
    });
    let sentinel_pgk_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(wrap_piece_group_key_bytes(sentinel.to_vec())),
        ..PieceGroupKeyViewOverrides::default()
    });

    let ek = build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        view: Some(sentinel_ek_view.clone()),
    });
    let su_ek = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(sentinel_ek_view),
        },
    );
    let pgk = build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        view: Some(sentinel_pgk_view.clone()),
    });
    let su_pgk = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(sentinel_pgk_view.clone()),
        },
    );

    let expected_ek_reason = CapsuleAndKeyFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        },
    );
    let ek_commit_err = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: Some(expected_ek_reason.clone()),
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                        form_descriptor: Some(
                            EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        parameter_set_digest: None,
                        key_material: Some(wrap_derived_key_bytes(sentinel.repeat(2))),
                    })),
                },
            )),
        },
    );

    let expected_pgk_reason =
        CapsuleAndKeyFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ));
    let pgk_commit_err =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(expected_pgk_reason.clone()),
            unconsumed: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: Some(sentinel_pgk_view),
                },
            )),
        });

    let inner_codec = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 192,
        actual_bytes: 0,
    };
    let inner_secret = SecretWrapperError::EmptyDigestKey;
    let inner_single_use = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let inner_dep = DeploymentIdentityError::ZeroDeploymentId;
    let inner_geom = PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 9 };
    let inner_cred = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99,
    };

    let err_codec = CapsuleAndKeyFormsError::CanonicalCodec(inner_codec.clone());
    let err_secret = CapsuleAndKeyFormsError::SecretWrapper(inner_secret);
    let err_single = CapsuleAndKeyFormsError::SingleUseWrapper(inner_single_use);
    let err_dep = CapsuleAndKeyFormsError::DeploymentIdentity(inner_dep.clone());
    let err_geom = CapsuleAndKeyFormsError::PieceGeometry(inner_geom.clone());
    let err_cred = CapsuleAndKeyFormsError::CredentialForms(inner_cred.clone());

    let direct_errors = [
        CapsuleAndKeyFormsError::EmptyProductEncoding,
        CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 9 },
        CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::CapsuleForm,
            unrecognized_name: "SENTINEL_SECRET_NAME".to_owned(),
        },
        CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::CapsuleForm,
            wire_code: 99,
        },
        CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        },
        CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 32,
            encoding_bytes: usize::MAX,
        },
        CapsuleAndKeyFormsError::CapsuleFormMismatch {
            expected_form: CapsuleFormDescriptor::C12MpCat5Asset,
            actual_form: CapsuleFormDescriptor::BonehBoyenBn254Asset,
        },
        CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
            expected_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            actual_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        },
        CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            actual_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        },
        CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
            expected_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
            actual_form: WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
        },
        CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
            expected_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            actual_form: SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256,
        },
        CapsuleAndKeyFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::C12MpCat5Asset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        },
        CapsuleAndKeyFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
        },
        CapsuleAndKeyFormsError::WrapSuiteMismatch {
            expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        CapsuleAndKeyFormsError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        CapsuleAndKeyFormsError::ZeroCapsuleComponent,
        CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding,
        CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey,
        CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::DerivedKeyMaterial,
            actual_kind: SecretMaterialKind::PieceGroupKey,
        },
        CapsuleAndKeyFormsError::EncapsulatedKeyByteLengthMismatch {
            expected_bytes: 64,
            actual_bytes: 32,
        },
        CapsuleAndKeyFormsError::ZeroEncapsulatedKey,
        CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::PieceGroupKey,
            actual_kind: SecretMaterialKind::DerivedKeyMaterial,
        },
        CapsuleAndKeyFormsError::PieceGroupKeyByteLengthMismatch {
            expected_bytes: 32,
            actual_bytes: 64,
        },
        CapsuleAndKeyFormsError::ZeroPieceGroupKey,
    ];

    // Act
    let secret_rendered = [
        format!("{ek:?}"),
        format!("{ek}"),
        format!("{su_ek:?}"),
        format!("{su_ek}"),
        format!("{pgk:?}"),
        format!("{pgk}"),
        format!("{su_pgk:?}"),
        format!("{su_pgk}"),
        format!("{ek_commit_err:?}"),
        format!("{ek_commit_err}"),
        format!("{pgk_commit_err:?}"),
        format!("{pgk_commit_err}"),
    ];
    let ek_commit_reason = ek_commit_err.reason();
    let pgk_commit_reason = pgk_commit_err.reason();
    let ek_commit_source = ek_commit_err
        .source()
        .and_then(|src| src.downcast_ref::<CapsuleAndKeyFormsError>());
    let pgk_commit_source = pgk_commit_err
        .source()
        .and_then(|src| src.downcast_ref::<CapsuleAndKeyFormsError>());
    let src_codec = err_codec
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
    let src_secret = err_secret
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>());
    let src_single = err_single
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());
    let src_dep = err_dep
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());
    let src_geom = err_geom
        .source()
        .and_then(|src| src.downcast_ref::<PieceGeometryError>());
    let src_cred = err_cred
        .source()
        .and_then(|src| src.downcast_ref::<CredentialFormsError>());

    // Assert
    for text in &secret_rendered {
        assert!(!text.is_empty());
        assert!(!text.contains("SENTINEL_SECRET"));
    }
    assert!(secret_rendered[1].contains("encapsulated_key_c12_mp_cat5_asset"));
    assert!(secret_rendered[3].contains("encapsulated_key_c12_mp_cat5_asset"));
    assert!(secret_rendered[5].contains("piece_group_key_aes256_ctr_64_iv_64_block"));
    assert!(secret_rendered[7].contains("piece_group_key_aes256_ctr_64_iv_64_block"));
    assert!(secret_rendered[9].contains("encapsulated_key_alternative_d_dual_entitlement"));
    assert!(secret_rendered[11].contains("piece_group_key_aes256_ctr_64_iv_64_block"));

    assert_eq!(ek_commit_reason, &expected_ek_reason);
    assert_eq!(pgk_commit_reason, &expected_pgk_reason);
    assert_eq!(ek_commit_source, Some(&expected_ek_reason));
    assert_eq!(pgk_commit_source, Some(&expected_pgk_reason));
    assert_eq!(src_codec, Some(&inner_codec));
    assert_eq!(src_secret, Some(&inner_secret));
    assert_eq!(src_single, Some(&inner_single_use));
    assert_eq!(src_dep, Some(&inner_dep));
    assert_eq!(src_geom, Some(&inner_geom));
    assert_eq!(src_cred, Some(&inner_cred));
    assert!(!err_codec.to_string().is_empty());
    assert!(!err_secret.to_string().is_empty());
    assert!(!err_single.to_string().is_empty());
    assert!(!err_dep.to_string().is_empty());
    assert!(!err_geom.to_string().is_empty());
    assert!(!err_cred.to_string().is_empty());

    assert_eq!(direct_errors.len(), 25);
    for direct in &direct_errors {
        let rendered = direct.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("SENTINEL_SECRET"));
        assert!(direct.source().is_none());
    }
} // secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources

/// Covers: CR-06@v2, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in capsule_and_key_forms derives total Ord matching its ALL slice and ascending wire_code order.
/// Arrange: ALL slices of all three identifiers, all five form descriptors, and CapsuleAndKeyFormsConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::{
        CapsuleAndKeyFormsConformanceCheck, CapsuleAndKeyFormsDomain,
        CapsuleAndKeyFormsEncodingVersion,
    };
    fn assert_coded_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_coded_ord(
        &CapsuleAndKeyFormsDomain::ALL,
        CapsuleAndKeyFormsDomain::wire_code,
    );
    assert_coded_ord(
        &CapsuleAndKeyFormsEncodingVersion::ALL,
        CapsuleAndKeyFormsEncodingVersion::wire_code,
    );
    assert_coded_ord(
        &SidecarWrapSuiteIdentifier::ALL,
        SidecarWrapSuiteIdentifier::wire_code,
    );
    assert_coded_ord(
        &CapsuleFormDescriptor::ALL,
        CapsuleFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &EncapsulatedKeyFormDescriptor::ALL,
        EncapsulatedKeyFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &PieceGroupKeyFormDescriptor::ALL,
        PieceGroupKeyFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &WrappedPieceGroupKeyFormDescriptor::ALL,
        WrappedPieceGroupKeyFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &SidecarEntryFormDescriptor::ALL,
        SidecarEntryFormDescriptor::wire_code,
    );
    assert!(
        CapsuleAndKeyFormsConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    let checks: BTreeSet<CapsuleAndKeyFormsConformanceCheck> =
        CapsuleAndKeyFormsConformanceCheck::ALL
            .iter()
            .rev()
            .copied()
            .collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        CapsuleAndKeyFormsConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
