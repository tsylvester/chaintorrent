//! Unit tests for `Secp256k1Error::into_signature_error` and `Secp256k1FamilyErrorParams` total ordering (`CR-03`, `X33`).

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use signature_port::declaration::{
    SignatureDeclarationError, SignatureIdentifier, SignatureLayerRole,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};
use signature_port::error::{
    SignatureCauseKind, SignatureDisposition, SignatureError, SignatureErrorClassification,
    SignatureErrorParamsOverrides, SignaturePreEffectDisposition, SignatureRecoverableSignCause,
    SignatureVerifyCause, build_signature_error_params,
};

use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides,
    Secp256k1FamilyErrorParams, Secp256k1FamilyErrorParamsOverrides, Secp256k1SignReason,
    Secp256k1VerifyReason, build_secp256k1_error, build_secp256k1_family_error_params,
};

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: CR-03, X33, BRANCH-LIFT-SIGN-INTO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts Sign Secp256k1Error into SignatureError preserving member_identifier, stage_idempotency_key, exact pre-effect disposition, boxed &Secp256k1Error with unconsumed_signing_material == None recoverable by downcast_member_source, and moved SingleUseSigningMaterial on the outer SignatureError.
/// Arrange: one Sign ValueRefusal carrying SingleUseSigningMaterial with stage key Some(key) and one Sign PreEffectFailure without material and stage key None, plus independent expected SignatureError values.
/// Act: lift both via into_signature_error, downcast their member sources, and move out unconsumed_signing_material from the lifted ValueRefusal error.
/// Assert: lifted outer errors equal expected SignatureError values, downcast_member_source recovers exact &Secp256k1Error values with has_unconsumed_signing_material == false, and outer into_unconsumed_signing_material recovers the exact SingleUseSigningMaterial.
#[test]
fn into_signature_error_lifts_sign_error_moving_single_use_material_to_outer_error() {
    // Arrange
    let family_params =
        build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides::default());
    let expected_stage_key = family_params.stage_idempotency_key;
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
            ..SigningKeyConstructorParamsOverrides::default()
        });

    let sign_refusal = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let expected_inner_refusal = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer_refusal = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(expected_stage_key),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
                                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                            },
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
        },
    ));

    let sign_pre_effect = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DeterministicSigningRefused,
            unconsumed_signing_material: None,
        }),
    });
    let expected_inner_pre_effect = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DeterministicSigningRefused,
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer_pre_effect = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(None),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::PreEffectFailure,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::DeterministicSigningRefused,
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: None,
            }),
        },
    ));

    // Act
    let lifted_refusal = sign_refusal.into_signature_error(family_params);
    let lifted_pre_effect = sign_pre_effect.into_signature_error(
        build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides {
            stage_idempotency_key: Some(None),
        }),
    );

    // Assert
    assert_eq!(lifted_refusal, expected_outer_refusal);
    assert_eq!(
        lifted_refusal.cause_kind(),
        SignatureCauseKind::MemberSource
    );
    let downcast_refusal = lifted_refusal.downcast_member_source::<Secp256k1Error>();
    assert_eq!(downcast_refusal, Some(&expected_inner_refusal));
    if let Some(inner) = downcast_refusal {
        assert!(!inner.has_unconsumed_signing_material());
    }
    assert_eq!(
        lifted_refusal.into_unconsumed_signing_material().as_ref(),
        Some(&expected_material),
    );

    assert_eq!(lifted_pre_effect, expected_outer_pre_effect);
    assert_eq!(
        lifted_pre_effect.downcast_member_source::<Secp256k1Error>(),
        Some(&expected_inner_pre_effect),
    );
    assert!(!lifted_pre_effect.has_unconsumed_signing_material());
} // into_signature_error_lifts_sign_error_moving_single_use_material_to_outer_error

/// Covers: CR-03, X33, BRANCH-LIFT-VERIFY-INTO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts Verify Secp256k1Error into SignatureError preserving member_identifier, stage_idempotency_key, exact disposition, boxed &Secp256k1Error recoverable by downcast_member_source, and has_unconsumed_signing_material == false.
/// Arrange: one Verify ValueRefusal (NonCanonicalHighSSignature) with stage key Some(key) and one Verify PreEffectFailure (VerificationProduct) with stage key None.
/// Act: lift both via into_signature_error and downcast their opaque member sources.
/// Assert: lifted outer errors equal expected SignatureError values, downcast_member_source recovers exact &Secp256k1Error values, and neither carries unconsumed signing material.
#[test]
fn into_signature_error_lifts_verify_error_with_opaque_member_source_intact() {
    // Arrange
    let family_params =
        build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides::default());
    let verify_refusal = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
        }),
    });
    let expected_inner_refusal = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
        }),
    });
    let expected_outer_refusal = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(family_params.stage_idempotency_key),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::ValueRefusal,
                cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                    Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Verify {
                            reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
                        }),
                    },
                ))),
            }),
        },
    ));

    let verify_product = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::VerificationProduct(
                SignatureDeclarationError::EmptyProductEncoding,
            ),
        }),
    });
    let expected_inner_product = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::VerificationProduct(
                SignatureDeclarationError::EmptyProductEncoding,
            ),
        }),
    });
    let expected_outer_product = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(None),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::PreEffectFailure,
                cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                    Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Verify {
                            reason: Secp256k1VerifyReason::VerificationProduct(
                                SignatureDeclarationError::EmptyProductEncoding,
                            ),
                        }),
                    },
                ))),
            }),
        },
    ));

    // Act
    let lifted_refusal = verify_refusal.into_signature_error(family_params);
    let lifted_product = verify_product.into_signature_error(build_secp256k1_family_error_params(
        Secp256k1FamilyErrorParamsOverrides {
            stage_idempotency_key: Some(None),
        },
    ));

    // Assert
    assert_eq!(lifted_refusal, expected_outer_refusal);
    assert_eq!(
        lifted_refusal.downcast_member_source::<Secp256k1Error>(),
        Some(&expected_inner_refusal),
    );
    assert!(!lifted_refusal.has_unconsumed_signing_material());

    assert_eq!(lifted_product, expected_outer_product);
    assert_eq!(
        lifted_product.downcast_member_source::<Secp256k1Error>(),
        Some(&expected_inner_product),
    );
    assert!(!lifted_product.has_unconsumed_signing_material());
} // into_signature_error_lifts_verify_error_with_opaque_member_source_intact

/// Covers: CR-03, BRANCH-FAMILY-ERROR-PARAMS-TOTAL-ORDER
/// Contract: Secp256k1FamilyErrorParams orders None before Some(key) and orders distinct keys deterministically via StageIdempotencyKey::cmp, consistent with Eq, Hash, BTreeSet, and BTreeMap.
/// Arrange: one None Secp256k1FamilyErrorParams and two distinct Some(key) Secp256k1FamilyErrorParams values (with ascending correlation_id / timestamp) plus a duplicate of the middle entry.
/// Act: compare pairs under Ord/PartialOrd, compute hashes, and store entries in a BTreeSet and BTreeMap.
/// Assert: None < earlier < later, duplicate compares Equal with equal hash, BTreeSet iterates in strictly ascending order with 3 unique elements, and BTreeMap retrieves each mapped tag.
#[test]
fn family_error_params_obeys_canonical_total_order_with_eq_and_hash() {
    // Arrange
    let earlier_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x01_u8; 32]),
        issued_at_unix_millis: Some(1_700_000_000_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let later_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x02_u8; 32]),
        issued_at_unix_millis: Some(1_700_000_001_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let none_params = build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides {
        stage_idempotency_key: Some(None),
    });
    let earlier_params = build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides {
        stage_idempotency_key: Some(Some(earlier_key)),
    });
    let earlier_duplicate =
        build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides {
            stage_idempotency_key: Some(Some(earlier_key)),
        });
    let later_params = build_secp256k1_family_error_params(Secp256k1FamilyErrorParamsOverrides {
        stage_idempotency_key: Some(Some(later_key)),
    });

    // Act
    let set_order: Vec<Secp256k1FamilyErrorParams> =
        BTreeSet::from([later_params, earlier_params, none_params, earlier_duplicate])
            .into_iter()
            .collect();
    let map = BTreeMap::from([
        (later_params, "later"),
        (none_params, "none"),
        (earlier_params, "earlier"),
    ]);

    // Assert
    assert_eq!(none_params.cmp(&earlier_params), Ordering::Less);
    assert_eq!(earlier_params.cmp(&later_params), Ordering::Less);
    assert_eq!(earlier_params.cmp(&earlier_duplicate), Ordering::Equal);
    assert_eq!(
        earlier_params.partial_cmp(&earlier_duplicate),
        Some(Ordering::Equal),
    );
    assert_eq!(earlier_params, earlier_duplicate);
    assert_eq!(hash_of(&earlier_params), hash_of(&earlier_duplicate));
    assert_eq!(set_order, vec![none_params, earlier_params, later_params]);
    assert_eq!(map.get(&none_params), Some(&"none"));
    assert_eq!(map.get(&earlier_params), Some(&"earlier"));
    assert_eq!(map.get(&later_params), Some(&"later"));
} // family_error_params_obeys_canonical_total_order_with_eq_and_hash
