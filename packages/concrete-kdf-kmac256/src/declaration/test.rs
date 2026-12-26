//! Unit tests for `Kmac256StaticDeclaration` construction, Option H1 capability projections, sponge/byte bound constants, and `kmac256_declaration`.

use std::collections::BTreeSet;

use crate::settings::{
    KMAC256_DECLARED_SETTING_COUNT, KMAC256_MEMBER_IDENTIFIER,
    Kmac256SettingsConstructorParamsOverrides, build_kmac256_settings,
};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretCustodyClass,
    SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KdfCrashRepetition, KdfFinalityDeclaration, KdfIdentifier,
    KdfOperationMode, MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES,
    MAX_KDF_OUTPUT_BYTES, MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, MAX_C12_MP_TRAPDOOR_T0_BYTES,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::{
    KMAC256_DECLARATION_MEMBER, KMAC256_DECLARED_INNER_FAMILY_COUNT, KMAC256_KECCAK_CAPACITY_BITS,
    KMAC256_KECCAK_RATE_BYTES, KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES,
    KMAC256_MAX_KEY_BYTES, KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES,
    KMAC256_MIN_CUSTOMIZATION_BYTES, KMAC256_MIN_KEY_BYTES, KMAC256_MIN_OUTPUT_BYTES,
    KMAC256_SECURITY_STRENGTH_BITS, KMAC256_SIDECAR_WRAP_SUITE, KMAC256_SUITE_KDF,
    Kmac256DeclarationDepsOverrides, Kmac256DeclarationError, Kmac256DeclarationFn,
    Kmac256DeclarationParamsOverrides, Kmac256DeclarationPayloadOverrides,
    Kmac256DeclarationSuccessReturn, Kmac256StaticDeclaration,
    Kmac256StaticDeclarationAdmittedParamsOverrides,
    Kmac256StaticDeclarationConstructorParamsOverrides, build_kmac256_declaration_deps,
    build_kmac256_declaration_params, build_kmac256_declaration_payload,
    build_kmac256_static_declaration, build_kmac256_static_declaration_admitted_params,
    build_kmac256_static_declaration_constructor_params, kmac256_declaration,
    mock_kmac256_declaration,
};

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-TRY-NEW-MEMBER-MISMATCH
/// Contract: Kmac256StaticDeclaration::try_new refuses KdfIdentifier::Blake3Keyed with MemberMismatch even when suite_kdf and sidecar_wrap_suite match KMAC256.
/// Arrange: constructor params overriding member to KdfIdentifier::Blake3Keyed alongside default valid constructor params.
/// Act: invoke Kmac256StaticDeclaration::try_new on both mismatched and matching member inputs.
/// Assert: Blake3Keyed returns Err(MemberMismatch) while Kmac256 returns Ok.
#[test]
fn static_declaration_try_new_refuses_member_mismatch() {
    // Arrange
    let mismatched_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..Default::default()
        },
    );
    let valid_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let refused = Kmac256StaticDeclaration::try_new(mismatched_params);
    let admitted = Kmac256StaticDeclaration::try_new(valid_params);

    // Assert
    assert_eq!(
        refused,
        Err(Kmac256DeclarationError::MemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            actual_member: KdfIdentifier::Blake3Keyed,
        })
    );
    assert!(admitted.is_ok());
} // static_declaration_try_new_refuses_member_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-TRY-NEW-SUITE-MISMATCH
/// Contract: Kmac256StaticDeclaration::try_new refuses SuiteKdfIdentifier::Blake3Keyed with SuiteIdentifierMismatch when member is KdfIdentifier::Kmac256.
/// Arrange: constructor params overriding suite_kdf to SuiteKdfIdentifier::Blake3Keyed alongside default valid constructor params.
/// Act: invoke Kmac256StaticDeclaration::try_new on both inputs.
/// Assert: classical SuiteKdfIdentifier::Blake3Keyed returns Err(SuiteIdentifierMismatch) while SuiteKdfIdentifier::Kmac256 returns Ok.
#[test]
fn static_declaration_try_new_refuses_suite_kdf_mismatch() {
    // Arrange
    let mismatched_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides {
            suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
            ..Default::default()
        },
    );
    let valid_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let refused = Kmac256StaticDeclaration::try_new(mismatched_params);
    let admitted = Kmac256StaticDeclaration::try_new(valid_params);

    // Assert
    assert_eq!(
        refused,
        Err(Kmac256DeclarationError::SuiteIdentifierMismatch {
            expected_suite_kdf: SuiteKdfIdentifier::Kmac256,
            actual_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
        })
    );
    assert!(admitted.is_ok());
} // static_declaration_try_new_refuses_suite_kdf_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-TRY-NEW-WRAP-SUITE-MISMATCH
/// Contract: Kmac256StaticDeclaration::try_new refuses SidecarWrapSuiteIdentifier::Blake3KeyedClassical with WrapSuiteMismatch when member and suite_kdf match Kmac256.
/// Arrange: constructor params overriding sidecar_wrap_suite to SidecarWrapSuiteIdentifier::Blake3KeyedClassical alongside default valid constructor params.
/// Act: invoke Kmac256StaticDeclaration::try_new on both inputs.
/// Assert: classical SidecarWrapSuiteIdentifier::Blake3KeyedClassical returns Err(WrapSuiteMismatch) while Kmac256OptionH1 returns Ok.
#[test]
fn static_declaration_try_new_refuses_sidecar_wrap_suite_mismatch() {
    // Arrange
    let mismatched_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides {
            sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..Default::default()
        },
    );
    let valid_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let refused = Kmac256StaticDeclaration::try_new(mismatched_params);
    let admitted = Kmac256StaticDeclaration::try_new(valid_params);

    // Assert
    assert_eq!(
        refused,
        Err(Kmac256DeclarationError::WrapSuiteMismatch {
            expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert!(admitted.is_ok());
} // static_declaration_try_new_refuses_sidecar_wrap_suite_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-ADMITTED-NO-SETTINGS
/// Contract: pre-settings Kmac256StaticDeclaration construction via try_new and from_admitted_settings projects has_admitted_settings() == false, zero setting and inner-family counts, pure stateless effect policies, and NIST SP 800-185 sponge/byte bound constants.
/// Arrange: Kmac256StaticDeclarationConstructorParams and Kmac256StaticDeclarationAdmittedParams with admitted_settings overridden to None.
/// Act: construct both static declarations and query every scalar accessor, associated constant, and bound constant.
/// Assert: try_new and from_admitted_settings yield equal declarations with None settings, 0 declared settings/inner families, NoIrreversibleEffect, StatelessDeterministic, and aligned sponge/byte/bit constants.
#[test]
fn static_declaration_admitted_without_settings_projects_scalar_and_sponge_bounds() {
    // Arrange
    let try_new_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(None),
            ..Default::default()
        },
    );
    let admitted_params = build_kmac256_static_declaration_admitted_params(
        Kmac256StaticDeclarationAdmittedParamsOverrides {
            admitted_settings: Some(None),
        },
    );

    // Act
    let from_try_new = Kmac256StaticDeclaration::try_new(try_new_params).unwrap();
    let from_admitted = Kmac256StaticDeclaration::from_admitted_settings(admitted_params);

    // Assert
    assert_eq!(from_try_new, from_admitted);
    assert_eq!(Kmac256StaticDeclaration::MEMBER, KMAC256_DECLARATION_MEMBER);
    assert_eq!(KMAC256_DECLARATION_MEMBER, KMAC256_MEMBER_IDENTIFIER);
    assert_eq!(Kmac256StaticDeclaration::SUITE_KDF, KMAC256_SUITE_KDF);
    assert_eq!(
        Kmac256StaticDeclaration::SIDECAR_WRAP_SUITE,
        KMAC256_SIDECAR_WRAP_SUITE
    );
    assert_eq!(
        Kmac256StaticDeclaration::DECLARED_SETTING_COUNT,
        KMAC256_DECLARED_SETTING_COUNT
    );
    assert_eq!(
        Kmac256StaticDeclaration::DECLARED_INNER_FAMILY_COUNT,
        KMAC256_DECLARED_INNER_FAMILY_COUNT
    );
    assert_eq!(from_try_new.member(), KdfIdentifier::Kmac256);
    assert_eq!(from_try_new.suite_kdf(), SuiteKdfIdentifier::Kmac256);
    assert_eq!(
        from_try_new.sidecar_wrap_suite(),
        SidecarWrapSuiteIdentifier::Kmac256OptionH1
    );
    assert_eq!(from_try_new.admitted_settings(), None);
    assert!(!from_try_new.has_admitted_settings());
    assert_eq!(from_try_new.declared_setting_count(), 0_usize);
    assert_eq!(from_try_new.declared_inner_family_count(), 0_usize);
    assert_eq!(
        from_try_new.finality(),
        KdfFinalityDeclaration::NoIrreversibleEffect
    );
    assert_eq!(
        from_try_new.crash_repetition(),
        KdfCrashRepetition::StatelessDeterministic
    );
    assert_eq!(KMAC256_SECURITY_STRENGTH_BITS, 256_usize);
    assert_eq!(KMAC256_KECCAK_CAPACITY_BITS, 512_usize);
    assert_eq!(KMAC256_KECCAK_RATE_BYTES, 136_usize);
    assert_eq!(KMAC256_MIN_KEY_BYTES, MIN_KDF_KEY_BYTES);
    assert_eq!(KMAC256_MAX_KEY_BYTES, MAX_KDF_KEY_BYTES);
    assert_eq!(KMAC256_MAX_KEY_BYTES, MAX_DIGEST_KEY_BYTE_LENGTH);
    assert_eq!(KMAC256_MIN_CUSTOMIZATION_BYTES, MIN_KDF_CUSTOMIZATION_BYTES);
    assert_eq!(KMAC256_MAX_CUSTOMIZATION_BYTES, MAX_KDF_CUSTOMIZATION_BYTES);
    assert_eq!(
        KMAC256_MAX_CUSTOMIZATION_BYTES,
        MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH
    );
    assert_eq!(KMAC256_MAX_CONTEXT_BYTES, MAX_KDF_CONTEXT_BYTES);
    const {
        assert!(KMAC256_MAX_CONTEXT_BYTES >= MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES);
    }
    assert_eq!(KMAC256_MIN_OUTPUT_BYTES, MIN_KDF_OUTPUT_BYTES);
    assert_eq!(KMAC256_MIN_OUTPUT_BYTES, KDF_OUTPUT_256_BYTES);
    assert_eq!(KMAC256_MIN_OUTPUT_BYTES, AES_256_PIECE_GROUP_KEY_BYTES);
    assert_eq!(KMAC256_MAX_OUTPUT_BYTES, MAX_KDF_OUTPUT_BYTES);
    const {
        assert!(KMAC256_MAX_OUTPUT_BYTES >= MAX_C12_MP_TRAPDOOR_T0_BYTES);
    }
    assert_eq!(KMAC256_MAX_OUTPUT_BITS, 2_097_152_usize);
    assert_eq!(KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES * 8_usize);
} // static_declaration_admitted_without_settings_projects_scalar_and_sponge_bounds

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-ADMITTED-WITH-SETTINGS
/// Contract: settings-bound Kmac256StaticDeclaration construction via try_new and from_admitted_settings binds Some(settings), sets has_admitted_settings() == true, and delegates declared_setting_count() to Kmac256Settings::declared_setting_count().
/// Arrange: admitted Kmac256Settings paired with constructor params and admitted params alongside a counterfactual None-settings static declaration.
/// Act: construct settings-bound declarations via try_new and from_admitted_settings and compare against the pre-settings declaration.
/// Assert: both constructors return identical declarations with admitted_settings() == Some(settings), has_admitted_settings() == true, declared_setting_count() == 0, and inequality against the pre-settings declaration.
#[test]
fn static_declaration_admitted_with_settings_binds_settings_and_delegates_count() {
    // Arrange
    let settings = build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default());
    let try_new_params = build_kmac256_static_declaration_constructor_params(
        Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(Some(settings)),
            ..Default::default()
        },
    );
    let admitted_params = build_kmac256_static_declaration_admitted_params(
        Kmac256StaticDeclarationAdmittedParamsOverrides {
            admitted_settings: Some(Some(settings)),
        },
    );
    let without_settings =
        build_kmac256_static_declaration(Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(None),
            ..Default::default()
        });

    // Act
    let from_try_new = Kmac256StaticDeclaration::try_new(try_new_params).unwrap();
    let from_admitted = Kmac256StaticDeclaration::from_admitted_settings(admitted_params);

    // Assert
    assert_eq!(from_try_new, from_admitted);
    assert_ne!(from_try_new, without_settings);
    assert_eq!(from_try_new.admitted_settings(), Some(settings));
    assert!(from_try_new.has_admitted_settings());
    assert_eq!(from_try_new.declared_setting_count(), 0_usize);
} // static_declaration_admitted_with_settings_binds_settings_and_delegates_count

/// Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-OPTION-H1-CAPABILITY-SETS
/// Contract: all sixteen Option H1 capability-set projections on Kmac256StaticDeclaration emit canonically ordered BTreeSets admitting full post-quantum/hybrid/classical capability domains while excluding DecryptedCredential outputs, Public single-use payloads, and non-dual-entitlement dual-KEM capsules.
/// Arrange: a built Kmac256StaticDeclaration instance.
/// Act: invoke all sixteen Option H1 capability-set projection methods.
/// Assert: every returned BTreeSet matches its exact expected closed-set membership, cardinality, and strict exclusion of DecryptedCredential, SingleUsePayloadKind::Public, and single-suite CapsuleFormDescriptor variants.
#[test]
fn static_declaration_projects_all_sixteen_option_h1_capability_sets() {
    // Arrange
    let declaration = build_kmac256_static_declaration(
        Kmac256StaticDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let statement_forms = declaration.admitted_statement_forms();
    let capability_choices = declaration.admitted_capability_choices();
    let identity_scopes = declaration.admitted_identity_scopes();
    let credential_forms = declaration.admitted_credential_forms();
    let counter_layouts = declaration.admitted_counter_layouts();
    let group_index_forms = declaration.admitted_group_index_forms();
    let deployment_id_forms = declaration.admitted_deployment_id_forms();
    let parameter_set_digest_forms = declaration.admitted_parameter_set_digest_forms();
    let custody_classes = declaration.admitted_secret_custody_classes();
    let key_material_kinds = declaration.admitted_key_material_kinds();
    let output_material_kinds = declaration.admitted_output_material_kinds();
    let single_use_payload_kinds = declaration.admitted_single_use_payload_kinds();
    let single_use_scopes = declaration.admitted_single_use_scopes();
    let encapsulated_key_forms = declaration.admitted_encapsulated_key_forms();
    let piece_group_key_forms = declaration.admitted_piece_group_key_forms();
    let dual_kem_capsule_forms = declaration.admitted_dual_kem_capsule_forms();

    // Assert
    assert_eq!(
        statement_forms,
        BTreeSet::from(CompatibilityStatementFormDescriptor::ALL)
    );
    assert_eq!(statement_forms.len(), 3);
    assert_eq!(
        capability_choices,
        BTreeSet::from(AlgebraicCapabilityChoice::ALL)
    );
    assert_eq!(capability_choices.len(), 5);
    assert_eq!(identity_scopes, BTreeSet::from(IdentityScope::ALL));
    assert_eq!(identity_scopes.len(), 2);
    assert_eq!(credential_forms, BTreeSet::from(CredentialForm::ALL));
    assert_eq!(credential_forms.len(), 7);
    assert_eq!(counter_layouts, BTreeSet::from(CounterLayout::ALL));
    assert_eq!(counter_layouts.len(), 2);
    assert_eq!(group_index_forms, BTreeSet::from(GroupIndexForm::ALL));
    assert_eq!(group_index_forms.len(), 2);
    assert_eq!(
        deployment_id_forms,
        BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(
        parameter_set_digest_forms,
        BTreeSet::from([ParameterSetDigestFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(custody_classes, BTreeSet::from(SecretCustodyClass::ALL));
    assert_eq!(custody_classes.len(), 2);
    assert_eq!(key_material_kinds, BTreeSet::from(SecretMaterialKind::ALL));
    assert_eq!(key_material_kinds.len(), 16);
    assert!(key_material_kinds.contains(&SecretMaterialKind::DecryptedCredential));
    assert_eq!(output_material_kinds.len(), 15);
    assert!(!output_material_kinds.contains(&SecretMaterialKind::DecryptedCredential));
    assert!(output_material_kinds.is_subset(&key_material_kinds));
    assert_eq!(
        single_use_payload_kinds,
        BTreeSet::from([SingleUsePayloadKind::Secret])
    );
    assert!(!single_use_payload_kinds.contains(&SingleUsePayloadKind::Public));
    assert_eq!(single_use_scopes, BTreeSet::from(SingleUseScope::ALL));
    assert_eq!(single_use_scopes.len(), 3);
    assert_eq!(
        encapsulated_key_forms,
        BTreeSet::from(EncapsulatedKeyFormDescriptor::ALL)
    );
    assert_eq!(encapsulated_key_forms.len(), 7);
    assert_eq!(
        piece_group_key_forms,
        BTreeSet::from(PieceGroupKeyFormDescriptor::ALL)
    );
    assert_eq!(piece_group_key_forms.len(), 2);
    assert_eq!(
        dual_kem_capsule_forms,
        BTreeSet::from([CapsuleFormDescriptor::AlternativeDDualEntitlement])
    );
} // static_declaration_projects_all_sixteen_option_h1_capability_sets

/// Covers: CR-05@v2, BRANCH-DECLARATION-MEMBER-MISMATCH@v2
/// Contract: kmac256_declaration refuses KdfIdentifier::Blake3Keyed in Kmac256DeclarationParams with MemberMismatch while admitting KdfIdentifier::Kmac256.
/// Arrange: fieldless Kmac256DeclarationDeps, Blake3Keyed params, Kmac256 params, and default declaration payload.
/// Act: invoke kmac256_declaration for both member selections.
/// Assert: Blake3Keyed returns Err(MemberMismatch) while Kmac256 succeeds.
#[test]
fn kmac256_declaration_refuses_member_mismatch() {
    // Arrange
    let deps = build_kmac256_declaration_deps(Kmac256DeclarationDepsOverrides::default());
    let blake3_params = build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
    });
    let kmac_params =
        build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides::default());
    let payload = build_kmac256_declaration_payload(Kmac256DeclarationPayloadOverrides::default());

    // Act
    let refused = kmac256_declaration(&deps, blake3_params, payload);
    let admitted = kmac256_declaration(&deps, kmac_params, payload);

    // Assert
    assert_eq!(
        refused,
        Err(Kmac256DeclarationError::MemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            actual_member: KdfIdentifier::Blake3Keyed,
        })
    );
    assert!(admitted.is_ok());
} // kmac256_declaration_refuses_member_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-COLLECT-PRE-SETTINGS@v2
/// Contract: kmac256_declaration collects the canonical KdfMemberDeclaration and Kmac256StaticDeclaration with admitted_settings == None for pre-settings declaration-graph inspection.
/// Arrange: fieldless Kmac256DeclarationDeps, Kmac256 params, and payload overriding admitted_settings to None.
/// Act: invoke kmac256_declaration for the pre-settings payload.
/// Assert: returns Ok(Kmac256DeclarationSuccessReturn) with canonical Kmac256 member_declaration admitting DualPrfCombine and static_declaration carrying admitted_settings() == None.
#[test]
fn kmac256_declaration_collects_pre_settings_declaration() {
    // Arrange
    let deps = build_kmac256_declaration_deps(Kmac256DeclarationDepsOverrides::default());
    let params = build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides::default());
    let payload = build_kmac256_declaration_payload(Kmac256DeclarationPayloadOverrides {
        admitted_settings: Some(None),
    });
    let expected_port_decl = KdfIdentifier::Kmac256.canonical_declaration().unwrap();
    let expected_static_decl =
        build_kmac256_static_declaration(Kmac256StaticDeclarationConstructorParamsOverrides {
            admitted_settings: Some(None),
            ..Default::default()
        });

    // Act
    let outcome = kmac256_declaration(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(Kmac256DeclarationSuccessReturn {
            member_declaration: expected_port_decl,
            static_declaration: expected_static_decl,
        })
    );
    let unwrapped = outcome.unwrap();
    assert_eq!(
        unwrapped.member_declaration.member(),
        KdfIdentifier::Kmac256
    );
    assert!(
        unwrapped
            .member_declaration
            .accepted_operation_modes()
            .contains(&KdfOperationMode::DualPrfCombine)
    );
    assert_eq!(unwrapped.static_declaration.admitted_settings(), None);
    assert!(!unwrapped.static_declaration.has_admitted_settings());
} // kmac256_declaration_collects_pre_settings_declaration

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-COLLECT-WITH-ADMITTED-SETTINGS@v2
/// Contract: kmac256_declaration binds Some(settings) onto Kmac256StaticDeclaration alongside the canonical KdfMemberDeclaration, and mock_kmac256_declaration satisfies Kmac256DeclarationFn.
/// Arrange: fieldless Kmac256DeclarationDeps, Kmac256 params, admitted Kmac256Settings payload, and Kmac256DeclarationFn function pointers for production and mock_kmac256_declaration.
/// Act: invoke kmac256_declaration and mock_kmac256_declaration through Kmac256DeclarationFn.
/// Assert: production call returns Ok binding Some(settings) with has_admitted_settings() == true and declared_setting_count() == 0, matching mock_kmac256_declaration default output.
#[test]
fn kmac256_declaration_collects_declaration_with_admitted_settings() {
    // Arrange
    let deps = build_kmac256_declaration_deps(Kmac256DeclarationDepsOverrides::default());
    let params = build_kmac256_declaration_params(Kmac256DeclarationParamsOverrides::default());
    let settings = build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default());
    let payload = build_kmac256_declaration_payload(Kmac256DeclarationPayloadOverrides {
        admitted_settings: Some(Some(settings)),
    });
    let prod_fn: Kmac256DeclarationFn = kmac256_declaration;
    let mock_fn: Kmac256DeclarationFn = mock_kmac256_declaration;

    // Act
    let prod_outcome = prod_fn(&deps, params, payload);
    let mock_outcome = mock_fn(&deps, params, payload);

    // Assert
    let expected = Kmac256DeclarationSuccessReturn {
        member_declaration: KdfIdentifier::Kmac256.canonical_declaration().unwrap(),
        static_declaration: build_kmac256_static_declaration(
            Kmac256StaticDeclarationConstructorParamsOverrides {
                admitted_settings: Some(Some(settings)),
                ..Default::default()
            },
        ),
    };
    assert_eq!(prod_outcome, Ok(expected.clone()));
    assert_eq!(mock_outcome, Ok(expected));
    let unwrapped = prod_outcome.unwrap();
    assert_eq!(
        unwrapped.static_declaration.admitted_settings(),
        Some(settings)
    );
    assert!(unwrapped.static_declaration.has_admitted_settings());
    assert_eq!(
        unwrapped.static_declaration.declared_setting_count(),
        0_usize
    );
} // kmac256_declaration_collects_declaration_with_admitted_settings
