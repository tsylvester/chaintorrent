//! Unit tests proving `SigningKeyProduct`, `SingleUseSigningMaterial`, `SingleUseSigningMaterialCommitError`, and `SigningMaterialSlot` construction, borrow-only receipt decoding, keyed digests, commit recovery, and secret-free rendering (`CR-03`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_commit_params, build_single_use_commit_receipt, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
};
use protocol_products::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, SignatureSchemeId,
};

use super::{
    CompositeComponentKeyCommitmentsOverrides, ML_DSA_SEED_SIGNING_KEY_BYTES,
    SignatureDeclarationError, SignatureKeyUsageIsolation, SigningKeyConstructorParamsOverrides,
    SigningKeyDigestParamsOverrides, SigningKeyFormDescriptor, SigningKeyProduct,
    SigningKeyReceiptParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    SingleUseSigningMaterial, build_composite_component_key_commitments,
    build_signing_key_constructor_params, build_signing_key_digest_params,
    build_signing_key_product, build_signing_key_receipt_params, build_signing_key_view,
    build_single_use_signing_material,
};

/// Covers: S40, BRANCH-SIGNING-KEY-TRY-NEW-INVARIANT-REFUSAL
/// Contract: SigningKeyProduct::try_new and SingleUseSigningMaterial::try_new refuse scheme, usage-isolation, secret-material-kind, key-length, zero-commitment, zero-key, and S40 composite-component violations.
/// Arrange: ten invalid SigningKeyConstructorParams fixtures isolating each signing-key and S40 invariant violation.
/// Act: evaluate SigningKeyProduct::try_new and SingleUseSigningMaterial::try_new on each fixture.
/// Assert: both constructors return the exact expected SignatureDeclarationError variant for each violated invariant.
#[test]
fn signing_key_try_new_refuses_violated_key_and_s40_invariants() {
    // Arrange
    let wrong_scheme = build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SignatureSchemeId::Ed25519),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let wrong_isolation =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                usage_isolation: Some(
                    SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
                ),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let wrong_material_kind =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![0x55_u8; ML_DSA_SEED_SIGNING_KEY_BYTES]),
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let wrong_key_len =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: 16,
                        }),
                        secret_bytes: Some(vec![0x55_u8; 16]),
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let zero_key = build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0_u8; ML_DSA_SEED_SIGNING_KEY_BYTES]),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let zero_commitment =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                public_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let missing_components =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                composite_component_commitments: Some(None),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let unexpected_components =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::Ed25519),
                composite_component_commitments: Some(Some(
                    build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides::default(),
                    ),
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let zero_component =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                composite_component_commitments: Some(Some(
                    build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides {
                            mldsa_component_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            p384_component_commitment: None,
                        },
                    ),
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let colliding_component =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                public_key_commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                composite_component_commitments: Some(Some(
                    build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides {
                            mldsa_component_commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                            p384_component_commitment: None,
                        },
                    ),
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });

    let cases = [
        (
            wrong_scheme,
            SignatureDeclarationError::SchemeMismatch {
                expected_scheme: SignatureSchemeId::MlDsa87,
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            wrong_isolation,
            SignatureDeclarationError::KeyUsageIsolationMismatch {
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                actual_isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            },
        ),
        (
            wrong_material_kind,
            SignatureDeclarationError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::PostQuantumAnchorKey,
                actual_kind: SecretMaterialKind::IdentitySigningKey,
            },
        ),
        (
            wrong_key_len,
            SignatureDeclarationError::SigningKeyLengthInvalid {
                scheme_id: SignatureSchemeId::MlDsa87,
                actual_bytes: 16,
            },
        ),
        (
            zero_key,
            SignatureDeclarationError::ZeroSigningKeyBytes {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            zero_commitment,
            SignatureDeclarationError::ZeroPublicKeyCommitment,
        ),
        (
            missing_components,
            SignatureDeclarationError::MissingCompositeComponentCommitments {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            unexpected_components,
            SignatureDeclarationError::UnexpectedCompositeComponentCommitments {
                scheme_id: SignatureSchemeId::Ed25519,
            },
        ),
        (
            zero_component,
            SignatureDeclarationError::ZeroCompositeComponentCommitment {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            colliding_component,
            SignatureDeclarationError::DuplicateCompositeComponentCommitment {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
    ];

    for (params, expected_err) in cases {
        // Act
        let persistent_outcome = SigningKeyProduct::try_new(params.clone());
        let single_use_outcome = SingleUseSigningMaterial::try_new(params);

        // Assert
        assert_eq!(persistent_outcome, Err(expected_err.clone()));
        assert_eq!(single_use_outcome, Err(expected_err));
    }
} // signing_key_try_new_refuses_violated_key_and_s40_invariants

/// Covers: CR-03@v4, S40, BRANCH-SIGNING-KEY-TRY-NEW-VALID, BRANCH-SIGNING-KEY-INSPECT-DESCRIPTORS, BRANCH-SIGNING-KEY-DECODE-VALID, BRANCH-SIGNING-KEY-DECODE-FORM-MISMATCH, BRANCH-SIGNING-KEY-DECODE-MALFORMED-OR-INVARIANT-REFUSAL
/// Contract: SigningKeyProduct and SingleUseSigningMaterial round-trip composite and single-scheme views, project descriptors without exposing secret bytes, render secret-free Debug/Display, refuse form mismatches, and refuse corrupt wire frames while surfacing inner SingleUseWrapperError and KeyCommitmentError sources.
/// Arrange: composite SigningKeyProduct and SingleUseSigningMaterial carrying ASCII marker "SECRET_SIGNING_MATERIAL_DO_NOT_LEAK!!..." plus corrupted custody wrappers.
/// Act: inspect descriptors, format Debug/Display, decode valid receipts, decode under mismatched accepted_form, and decode corrupted frames.
/// Assert: form_descriptor() and single_use_form_descriptor() project the exact descriptors, valid views round-trip identically, Debug/Display omit the ASCII secret marker, form mismatch returns SigningKeyFormMismatch, and corrupt frames fail closed with intact Error::source references without consuming SingleUseSigningMaterial.
#[test]
fn signing_key_and_single_use_material_encode_inspect_decode_and_render_secret_free() {
    // Arrange
    let form = SigningKeyFormDescriptor::CompositeMlDsa87P384Seed;
    let mut secret_marker = b"SECRET_SIGNING_MATERIAL_DO_NOT_LEAK!!".to_vec();
    secret_marker.resize(form.key_byte_length(), 0x5C_u8);
    let expected_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
        signing_key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form.raw_key_secret_form_descriptor()),
                secret_bytes: Some(secret_marker),
            },
        )),
        ..SigningKeyViewOverrides::default()
    });
    let persistent = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(expected_view.clone()),
    });
    let single_use = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(expected_view.clone()),
    });

    let mut unknown_scheme_raw = persistent.custody.expose_secret_bytes().to_vec();
    unknown_scheme_raw[1] = 0xAA;
    unknown_scheme_raw[2] = 0xBB;
    let corrupt_persistent = SigningKeyProduct {
        form_descriptor: form,
        custody: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(form.secret_form_descriptor()),
            secret_bytes: Some(unknown_scheme_raw),
        }),
    };

    let mismatched_custody_su = SingleUseSigningMaterial {
        form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
        custody: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x33_u8; 16])),
        }),
    };

    // Act
    let persistent_decoded = persistent
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("valid persistent composite key decodes");
    let single_use_decoded = single_use
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("valid single-use composite key decodes without consuming custody");
    let form_mismatch_res = single_use.decode_receipt(build_signing_key_receipt_params(
        SigningKeyReceiptParamsOverrides {
            accepted_form: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
        },
    ));
    let corrupt_scheme_err = corrupt_persistent
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect_err("unknown u16 scheme code must fail closed");
    let su_wrapper_err = mismatched_custody_su
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
            },
        ))
        .expect_err("mismatched inner SingleUseFormDescriptor must fail closed");

    let debug_persistent = format!("{persistent:?}");
    let display_persistent = format!("{persistent}");
    let debug_single_use = format!("{single_use:?}");
    let display_single_use = format!("{single_use}");
    let debug_view = format!("{persistent_decoded:?}");

    // Assert
    assert_eq!(persistent.form_descriptor(), form);
    assert_eq!(single_use.form_descriptor(), form);
    assert_eq!(
        single_use.single_use_form_descriptor(),
        form.single_use_form_descriptor()
    );
    assert_eq!(persistent_decoded, expected_view);
    assert_eq!(single_use_decoded, expected_view);
    assert!(!debug_persistent.contains("SECRET_SIGNING_MATERIAL"));
    assert!(!display_persistent.contains("SECRET_SIGNING_MATERIAL"));
    assert!(!debug_single_use.contains("SECRET_SIGNING_MATERIAL"));
    assert!(!display_single_use.contains("SECRET_SIGNING_MATERIAL"));
    assert!(!debug_view.contains("SECRET_SIGNING_MATERIAL"));

    assert_eq!(
        form_mismatch_res,
        Err(SignatureDeclarationError::SigningKeyFormMismatch {
            expected_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            actual_form: form,
        })
    );
    let expected_kc = KeyCommitmentError::UnknownU16WireCode {
        domain: KeyCommitmentDomain::SignatureScheme,
        wire_code: 0xAABB,
    };
    assert_eq!(
        corrupt_scheme_err,
        SignatureDeclarationError::KeyCommitment(expected_kc.clone())
    );
    assert_eq!(
        corrupt_scheme_err
            .source()
            .and_then(|src| src.downcast_ref::<KeyCommitmentError>()),
        Some(&expected_kc)
    );
    let ed25519_form = SigningKeyFormDescriptor::Ed25519IdentitySeed;
    let expected_su = SingleUseWrapperError::ReceiptFormMismatch {
        expected_form: ed25519_form.single_use_form_descriptor(),
        actual_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 16,
        },
    };
    assert_eq!(
        su_wrapper_err,
        SignatureDeclarationError::SingleUseWrapper(expected_su)
    );
    assert_eq!(
        su_wrapper_err
            .source()
            .and_then(|src| src.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_su)
    );
} // signing_key_and_single_use_material_encode_inspect_decode_and_render_secret_free

/// Covers: CR-03@v4, S40, X33@v2, BRANCH-SIGNING-KEY-DIGEST-REFUSAL, BRANCH-SIGNING-KEY-DIGEST-VALID, BRANCH-SINGLE-USE-SIGNING-COMMIT-REFUSED, BRANCH-SINGLE-USE-SIGNING-COMMIT-ADMITTED, BRANCH-SIGNING-SLOT-PERSISTENT, BRANCH-SIGNING-SLOT-SINGLE-USE
/// Contract: SigningKeyProduct and SingleUseSigningMaterial compute domain-separated KMAC256 digests (tags 1_u8 vs 2_u8), refuse oversize contexts and empty digest keys, recover intact custody on refused HolderAssistedGrantEmission commit, commit under DurableStoreCustody/OutputEmission, and dispatch cleanly through SigningMaterialSlot.
/// Arrange: matching SigningKeyProduct and SingleUseSigningMaterial instances, valid and invalid SigningKeyDigestParams, and SigningMaterialSlot::Persistent / SingleUse variants.
/// Act: compute keyed_digest, evaluate oversize/empty-key digest refusals, exercise SigningMaterialSlot projections and into_single_use recovery, attempt refused commit, recover via into_unconsumed, and commit under DurableStoreCustody.
/// Assert: persistent and single-use digests are deterministic yet domain-separated, digest refusals match whole outer and source errors, SigningMaterialSlot projects form descriptors, borrow-decodes views, and returns None vs Some(unconsumed), SingleUseSigningMaterialCommitError renders secret-free diagnostics, and recovered single-use material commits cleanly.
#[test]
fn signing_key_and_single_use_keyed_digest_commit_recovery_and_slot_dispatch_hold() {
    // Arrange
    let form = SigningKeyFormDescriptor::MlDsa87PqAnchorSeed;
    let persistent = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let single_use = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let expected_single_use_copy =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let valid_digest_params = build_signing_key_digest_params(
        b"prf-digest-key-v1",
        b"signing-stage-ctx",
        SigningKeyDigestParamsOverrides,
    );
    let oversize_ctx = vec![0x41_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let oversize_digest_params = build_signing_key_digest_params(
        b"prf-digest-key-v1",
        &oversize_ctx,
        SigningKeyDigestParamsOverrides,
    );
    let empty_key_params =
        build_signing_key_digest_params(b"", b"signing-stage-ctx", SigningKeyDigestParamsOverrides);

    // Act
    let d_persistent_1 = persistent
        .keyed_digest(valid_digest_params)
        .expect("persistent signing key digest succeeds");
    let d_persistent_2 = persistent
        .keyed_digest(valid_digest_params)
        .expect("persistent signing key digest is deterministic");
    let d_single_use = single_use
        .keyed_digest(valid_digest_params)
        .expect("single-use signing key digest succeeds without consuming custody");
    let oversize_persistent_res = persistent.keyed_digest(oversize_digest_params);
    let oversize_su_res = single_use.keyed_digest(oversize_digest_params);
    let empty_key_persistent_err = persistent
        .keyed_digest(empty_key_params)
        .expect_err("empty digest key must fail");
    let empty_key_su_err = single_use
        .keyed_digest(empty_key_params)
        .expect_err("empty digest key on single-use must fail");

    let persistent_slot = SigningMaterialSlot::Persistent(persistent);
    let persistent_slot_form = persistent_slot.form_descriptor();
    let persistent_slot_view = persistent_slot
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("persistent slot decodes");
    let persistent_recovered = persistent_slot.into_single_use();

    let single_use_slot = SigningMaterialSlot::SingleUse(single_use);
    let single_use_slot_form = single_use_slot.form_descriptor();
    let single_use_slot_view = single_use_slot
        .decode_receipt(build_signing_key_receipt_params(
            SigningKeyReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("single-use slot borrow-decodes");
    let slot_recovered = single_use_slot
        .into_single_use()
        .expect("SingleUse slot yields move-only wrapper");

    // Assert
    assert_eq!(d_persistent_1, d_persistent_2);
    assert_ne!(d_persistent_1, d_single_use);
    assert_eq!(
        oversize_persistent_res,
        Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        oversize_su_res,
        Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_persistent_err,
        SignatureDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        empty_key_persistent_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        empty_key_su_err,
        SignatureDeclarationError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    let inner_su_err = empty_key_su_err
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());
    assert_eq!(
        inner_su_err,
        Some(&SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        inner_su_err
            .and_then(Error::source)
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(persistent_slot_form, form);
    assert_eq!(single_use_slot_form, form);
    assert_eq!(persistent_slot_view, single_use_slot_view);
    assert_eq!(persistent_recovered, None);
    assert_eq!(slot_recovered, expected_single_use_copy);

    let commit_err = slot_recovered
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Unscoped signing material refuses HolderAssistedGrantEmission");
    let expected_reason = SignatureDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    assert_eq!(commit_err.reason(), &expected_reason);
    assert_eq!(
        commit_err
            .source()
            .and_then(|src| src.downcast_ref::<SignatureDeclarationError>()),
        Some(&expected_reason)
    );
    let commit_err_debug = format!("{commit_err:?}");
    let commit_err_display = format!("{commit_err}");
    assert!(commit_err_display.contains(form.name()));
    assert!(!commit_err_debug.contains("0x64"));
    let unconsumed = commit_err.into_unconsumed();
    assert_eq!(unconsumed, expected_single_use_copy);
    let receipt = unconsumed
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect("recovered SingleUseSigningMaterial commits under DurableStoreCustody");
    assert_eq!(
        receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(form.single_use_form_descriptor()),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        })
    );
} // signing_key_and_single_use_keyed_digest_commit_recovery_and_slot_dispatch_hold
