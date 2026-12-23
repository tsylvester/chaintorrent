//! Unit tests proving `CR-03@v3` `NonEmptyDomainContextBounds`, `SignatureContextPolicyBounds`, `DeclaredComponentExclusions`, `SignatureStagePlanParams::new`, and `SignatureMemberDeclaration::new` (`CR-03@v3`, `LC08`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::{
    CompositeMlDsa65P384SigningKeyForm, CompositeMlDsa87P384SigningKeyForm,
    CompositeP384AcceptedMessageForm, DeclaredComponentExclusions,
    DeclaredComponentExclusionsConstructorParamsOverrides, EcdsaNistAcceptedMessageForm,
    Ed25519AcceptedMessageForm, EmptyDeclaredComponentExclusionsParamsOverrides,
    ExactNonEmptyDomainContextBoundsParamsOverrides,
    FullNonEmptyDomainContextBoundsParamsOverrides, MAX_DECLARED_COMPONENT_EXCLUSIONS,
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
    MlDsa65AcceptedMessageForm, MlDsa65SigningKeyForm, MlDsa87AcceptedMessageForm,
    MlDsa87SigningKeyForm, NonEmptyDomainContextBounds,
    NonEmptyDomainContextBoundsConstructorParamsOverrides, Secp256k1AcceptedMessageForm,
    SignatureByteWidthBounds, SignatureContextPolicy, SignatureContextPolicyBounds,
    SignatureDeclarationError, SignatureExactByteWidthParamsOverrides, SignatureIdentifier,
    SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMemberDeclarationFromSchemeParamsOverrides, SignatureMemberDeclarationParamsOverrides,
    SignatureOperationKind, SignatureSchemeDeclarationForms, SignatureStagePlanParams,
    SignatureStagePlanParamsFromTypedParamsOverrides, SignatureStagePlanParamsInputOverrides,
    build_declared_component_exclusions_constructor_params,
    build_empty_declared_component_exclusions_params,
    build_exact_non_empty_domain_context_bounds_params,
    build_full_non_empty_domain_context_bounds_params,
    build_non_empty_domain_context_bounds_constructor_params,
    build_signature_exact_byte_width_params, build_signature_member_declaration,
    build_signature_member_declaration_from_scheme_params, build_signature_stage_plan_params,
    build_signature_stage_plan_params_from_typed_params,
};

/// Covers: CR-03@v4, S40, X33@v2, BRANCH-NON-EMPTY-CONTEXT-BOUNDS-CONSTRUCT-AND-TRY-NEW, BRANCH-DECLARED-COMPONENT-EXCLUSIONS-EMPTY-AND-TRY-NEW, BRANCH-STAGE-PLAN-PARAMS-INFALLIBLE-NEW
/// Contract: NonEmptyDomainContextBounds, SignatureContextPolicyBounds, and DeclaredComponentExclusions construct infallibly or enforce boundary limits via try_new, and SignatureStagePlanParams::new seals identical validated plan parameters without runtime checks.
/// Arrange: full_policy_range and exact (1, 35, 255) context bounds, inverted/zero/oversize/valid try_new context bounds, empty/oversize/zero/max-64 component exclusions, and RequiredNonEmpty plus EmptyExternalStandard typed stage plan parameters.
/// Act: evaluate constructors, boundary admissions, accessors, conversions, and SignatureStagePlanParams::new across both context policies.
/// Assert: every invalid boundary input returns its exact SignatureDeclarationError, valid instances project exact bounds and sets, and SignatureStagePlanParams::new equals SignatureStagePlanParams::try_new.
#[test]
fn non_empty_context_bounds_policy_bounds_exclusions_and_infallible_stage_plan_new_hold() {
    // Arrange
    let full_params = build_full_non_empty_domain_context_bounds_params(
        FullNonEmptyDomainContextBoundsParamsOverrides,
    );
    let exact_min_params = build_exact_non_empty_domain_context_bounds_params(
        ExactNonEmptyDomainContextBoundsParamsOverrides {
            exact_bytes: Some(NonZeroU8::MIN),
        },
    );
    let exact_max_params = build_exact_non_empty_domain_context_bounds_params(
        ExactNonEmptyDomainContextBoundsParamsOverrides {
            exact_bytes: Some(NonZeroU8::MAX),
        },
    );
    let inverted_ctx_params = build_non_empty_domain_context_bounds_constructor_params(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(40),
            max_bytes: Some(12),
        },
    );
    let zero_min_ctx_params = build_non_empty_domain_context_bounds_constructor_params(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(0),
            max_bytes: Some(32),
        },
    );
    let over_max_ctx_params = build_non_empty_domain_context_bounds_constructor_params(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(1),
            max_bytes: Some(256),
        },
    );
    let valid_subrange_params = build_non_empty_domain_context_bounds_constructor_params(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(16),
            max_bytes: Some(128),
        },
    );

    let empty_excl_params = build_empty_declared_component_exclusions_params(
        EmptyDeclaredComponentExclusionsParamsOverrides,
    );
    let mut max_64_set = BTreeSet::new();
    for idx in 1_u8..=64_u8 {
        max_64_set.insert([idx; BYTES64_IDENTIFIER_BYTES]);
    }
    let mut over_64_set = max_64_set.clone();
    over_64_set.insert([65_u8; BYTES64_IDENTIFIER_BYTES]);
    let over_excl_params = build_declared_component_exclusions_constructor_params(
        DeclaredComponentExclusionsConstructorParamsOverrides {
            commitments: Some(over_64_set),
        },
    );
    let zero_excl_params = build_declared_component_exclusions_constructor_params(
        DeclaredComponentExclusionsConstructorParamsOverrides {
            commitments: Some(BTreeSet::from([[0_u8; BYTES64_IDENTIFIER_BYTES]])),
        },
    );
    let max_64_excl_params = build_declared_component_exclusions_constructor_params(
        DeclaredComponentExclusionsConstructorParamsOverrides {
            commitments: Some(max_64_set.clone()),
        },
    );

    // Act
    let full_range = NonEmptyDomainContextBounds::full_policy_range(full_params);
    let exact_min = NonEmptyDomainContextBounds::exact(exact_min_params);
    let exact_max = NonEmptyDomainContextBounds::exact(exact_max_params);
    let inverted_ctx_res = NonEmptyDomainContextBounds::try_new(inverted_ctx_params);
    let zero_min_ctx_res = NonEmptyDomainContextBounds::try_new(zero_min_ctx_params);
    let over_max_ctx_res = NonEmptyDomainContextBounds::try_new(over_max_ctx_params);
    let valid_subrange = NonEmptyDomainContextBounds::try_new(valid_subrange_params)
        .expect("16..=128 lies inside 1..=255");

    let req_policy_bounds = SignatureContextPolicyBounds::RequiredNonEmpty {
        declared_bounds: valid_subrange,
    };
    let empty_policy_bounds = SignatureContextPolicyBounds::EmptyExternalStandard;

    let empty_excl = DeclaredComponentExclusions::empty(empty_excl_params);
    let over_excl_res = DeclaredComponentExclusions::try_new(over_excl_params);
    let zero_excl_res = DeclaredComponentExclusions::try_new(zero_excl_params);
    let valid_64_excl = DeclaredComponentExclusions::try_new(max_64_excl_params)
        .expect("64 non-zero commitments fit MAX_DECLARED_COMPONENT_EXCLUSIONS");

    let typed_rotation_plan =
        SignatureStagePlanParams::new(build_signature_stage_plan_params_from_typed_params(
            SignatureStagePlanParamsFromTypedParamsOverrides {
                operation: Some(SignatureOperationKind::Sign),
                layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                context_policy_bounds: Some(req_policy_bounds),
                disallowed_component_exclusions: Some(valid_64_excl.clone()),
            },
        ));
    let expected_rotation_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(valid_subrange.into_byte_width_bounds()),
            required_replay_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
            disallowed_component_commitments: Some(max_64_set.clone()),
        });

    let typed_did_plan =
        SignatureStagePlanParams::new(build_signature_stage_plan_params_from_typed_params(
            SignatureStagePlanParamsFromTypedParamsOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                context_policy_bounds: None,
                disallowed_component_exclusions: None,
            },
        ));
    let expected_did_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
            context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
            declared_context_bounds: Some(SignatureByteWidthBounds::exact(
                build_signature_exact_byte_width_params(SignatureExactByteWidthParamsOverrides {
                    exact_bytes: Some(0),
                }),
            )),
            required_replay_mode: Some(None),
            disallowed_component_commitments: Some(BTreeSet::new()),
        });

    // Assert
    assert_eq!(full_range.min_bytes(), MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES);
    assert_eq!(full_range.max_bytes(), MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES);
    assert_eq!(exact_min.min_bytes(), 1);
    assert_eq!(exact_min.max_bytes(), 1);
    assert_eq!(exact_max.min_bytes(), 255);
    assert_eq!(exact_max.max_bytes(), 255);
    assert_eq!(
        inverted_ctx_res,
        Err(SignatureDeclarationError::InvalidByteWidthBounds {
            min_bytes: 40,
            max_bytes: 12,
        })
    );
    assert_eq!(
        zero_min_ctx_res,
        Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        over_max_ctx_res,
        Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            actual_bytes: 256,
        })
    );
    assert_eq!(
        req_policy_bounds.context_policy(),
        SignatureContextPolicy::RequiredNonEmpty
    );
    assert_eq!(
        req_policy_bounds.declared_context_bounds(),
        valid_subrange.into_byte_width_bounds()
    );
    assert_eq!(
        empty_policy_bounds.context_policy(),
        SignatureContextPolicy::EmptyExternalStandard
    );
    assert_eq!(empty_policy_bounds.declared_context_bounds().min_bytes(), 0);
    assert_eq!(empty_policy_bounds.declared_context_bounds().max_bytes(), 0);

    assert!(empty_excl.commitments().is_empty());
    assert!(empty_excl.into_commitments().is_empty());
    assert_eq!(
        over_excl_res,
        Err(
            SignatureDeclarationError::TooManyDeclaredComponentExclusions {
                actual_count: 65,
                max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
            }
        )
    );
    assert_eq!(
        zero_excl_res,
        Err(SignatureDeclarationError::ZeroDeclaredComponentExclusion)
    );
    assert_eq!(valid_64_excl.commitments(), &max_64_set);
    assert_eq!(valid_64_excl.into_commitments(), max_64_set);

    assert_eq!(typed_rotation_plan, expected_rotation_plan);
    assert_eq!(typed_did_plan, expected_did_plan);
} // non_empty_context_bounds_policy_bounds_exclusions_and_infallible_stage_plan_new_hold

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-MEMBER-DECLARATION-INFALLIBLE-NEW
/// Contract: SignatureMemberDeclaration::new constructs valid member declarations infallibly across all eight SignatureSchemeDeclarationForms variants without matching on member_identifier, projecting exact scheme_id, collaborator_set, key_usage_isolation, rotation authority, zero address-derivation/recovery, and widened slot forms matching SignatureMemberDeclaration::try_new.
/// Arrange: all eight SignatureSchemeDeclarationForms variants covering every narrowed signing-key and accepted-message form, including decoupled member_identifier (SignatureIdentifier::P384 paired with SignatureSchemeId::MlDsa87).
/// Act: evaluate scheme_forms.scheme_id(), narrowed form name() and into_form_descriptor(), and SignatureMemberDeclaration::new across all eight cases.
/// Assert: scheme_forms.scheme_id() projects the expected SignatureSchemeId, every narrowed form's name() equals into_form_descriptor().name(), and every infallibly constructed declaration equals its SignatureMemberDeclaration::try_new counterpart, exposes zero address derivation or public-key recovery, and grants rotation authority solely to MlDsa87.
#[test]
fn infallible_member_declaration_new_projects_all_eight_scheme_forms_without_matching_member_identifier()
 {
    // Arrange
    let cases = [
        (
            SignatureIdentifier::P384,
            SignatureSchemeId::MlDsa87,
            SignatureSchemeDeclarationForms::MlDsa87 {
                primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
                additional_signing_key_forms: BTreeSet::from(MlDsa87SigningKeyForm::ALL),
                primary_message_form:
                    MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(MlDsa87AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::MlDsa65,
            SignatureSchemeId::MlDsa65,
            SignatureSchemeDeclarationForms::MlDsa65 {
                primary_signing_key_form: MlDsa65SigningKeyForm::Seed,
                additional_signing_key_forms: BTreeSet::from(MlDsa65SigningKeyForm::ALL),
                primary_message_form:
                    MlDsa65AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(MlDsa65AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::CompositeMlDsa87P384,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            SignatureSchemeDeclarationForms::CompositeMlDsa87EcdsaP384Sha512 {
                primary_signing_key_form: CompositeMlDsa87P384SigningKeyForm::Seed,
                additional_signing_key_forms: BTreeSet::from(
                    CompositeMlDsa87P384SigningKeyForm::ALL,
                ),
                primary_message_form:
                    CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(CompositeP384AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::CompositeMlDsa65P384,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            SignatureSchemeDeclarationForms::CompositeMlDsa65EcdsaP384Sha512 {
                primary_signing_key_form: CompositeMlDsa65P384SigningKeyForm::Seed,
                additional_signing_key_forms: BTreeSet::from(
                    CompositeMlDsa65P384SigningKeyForm::ALL,
                ),
                primary_message_form:
                    CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(CompositeP384AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::Ed25519,
            SignatureSchemeId::Ed25519,
            SignatureSchemeDeclarationForms::Ed25519 {
                primary_message_form:
                    Ed25519AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(Ed25519AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::Secp256k1,
            SignatureSchemeId::Secp256k1,
            SignatureSchemeDeclarationForms::Secp256k1 {
                primary_message_form: Secp256k1AcceptedMessageForm::ClaimVoucherNonEmptyContext,
                additional_message_forms: BTreeSet::from(Secp256k1AcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::P256,
            SignatureSchemeId::EcdsaP256,
            SignatureSchemeDeclarationForms::EcdsaP256 {
                primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext,
                additional_message_forms: BTreeSet::from(EcdsaNistAcceptedMessageForm::ALL),
            },
        ),
        (
            SignatureIdentifier::P384,
            SignatureSchemeId::EcdsaP384,
            SignatureSchemeDeclarationForms::EcdsaP384 {
                primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext,
                additional_message_forms: BTreeSet::from(EcdsaNistAcceptedMessageForm::ALL),
            },
        ),
    ];

    for (member_identifier, expected_scheme, scheme_forms) in cases {
        // Act
        let projected_scheme = scheme_forms.scheme_id();
        let typed_params = build_signature_member_declaration_from_scheme_params(
            SignatureMemberDeclarationFromSchemeParamsOverrides {
                member_identifier: Some(member_identifier),
                scheme_forms: Some(scheme_forms),
            },
        );
        let built_infallible = SignatureMemberDeclaration::new(typed_params);
        let expected_via_try_new =
            build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
                member_identifier: Some(member_identifier),
                scheme_id: Some(expected_scheme),
                ..SignatureMemberDeclarationParamsOverrides::default()
            });

        // Assert
        assert_eq!(projected_scheme, expected_scheme);
        assert_eq!(built_infallible, expected_via_try_new);
        assert!(!built_infallible.exposes_address_derivation());
        assert!(!built_infallible.exposes_public_key_recovery());
        assert_eq!(
            built_infallible.has_pq_rotation_and_migration_authority(),
            expected_scheme == SignatureSchemeId::MlDsa87
        );
    }

    for form in MlDsa87SigningKeyForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in MlDsa65SigningKeyForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in CompositeMlDsa87P384SigningKeyForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in CompositeMlDsa65P384SigningKeyForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in MlDsa87AcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in MlDsa65AcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in CompositeP384AcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in Ed25519AcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in Secp256k1AcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
    for form in EcdsaNistAcceptedMessageForm::ALL {
        assert_eq!(form.name(), form.into_form_descriptor().name());
    }
} // infallible_member_declaration_new_projects_all_eight_scheme_forms_without_matching_member_identifier
