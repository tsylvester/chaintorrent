//! Unit tests proving `IW-04`, `CR-07`, and every branch contract of [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy,
    CredentialStoreOperationKind, CredentialStorePostEffectRefusalCapability,
    CredentialStoreSlotRelation, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::settings::{
    MACOS_KEYCHAIN_MEMBER_IDENTIFIER, MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL,
    MACOS_KEYCHAIN_SYNCHRONIZABLE, MacosKeychainSettingsConstructorParamsOverrides,
    build_macos_keychain_settings,
};

use super::{
    DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberFn,
    DeclareMacosKeychainMemberParamsOverrides, DeclareMacosKeychainMemberPayloadOverrides,
    MACOS_KEYCHAIN_ACCEPTED_SECRET_FORMS, MACOS_KEYCHAIN_ACCEPTED_SINGLE_USE_FORMS,
    MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS,
    MACOS_KEYCHAIN_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE,
    MACOS_KEYCHAIN_CRASH_REPETITION_POLICY, MACOS_KEYCHAIN_INNER_SELECTION_POLICY,
    MACOS_KEYCHAIN_PERFORMS_IRREVERSIBLE_EFFECT, MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
    MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION, MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
    MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS, MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES,
    MACOS_KEYCHAIN_SUPPORTED_OPERATIONS, MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS,
    MacosKeychainDeclarationBuilderOverrides, MacosKeychainDeclarationError,
    build_declare_macos_keychain_member_params, build_declare_macos_keychain_member_payload,
    build_macos_keychain_declaration, declare_macos_keychain_member,
};

fn build_distinct_evm_principal(fill_byte: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([fill_byte; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

/// Covers: IW-04, CR-07, BRANCH-DECLARE-VALID
/// Contract: static macOS Keychain declaration constants fix Bits256/Bits512 CustodyProtected wrapping-key forms, unscoped single-use forms, local-only non-synchronizable policy, ZeroInnerFamilySelections, Compensable/Resumable finality, DeduplicatedBySlotId crash policy, RefusalMayFollowProvisionalEffect, and V1 outcome records.
/// Arrange: fixed module constants from declaration and settings.
/// Act: inspect each constant and its secret/single-use form descriptors.
/// Assert: every constant matches the platform contract and CustodyProtected/Unscoped wrapping-key invariants.
#[test]
fn static_declaration_constants_match_platform_and_custody_invariants() {
    // Arrange
    let secret_forms = MACOS_KEYCHAIN_ACCEPTED_SECRET_FORMS;
    let single_use_forms = MACOS_KEYCHAIN_ACCEPTED_SINGLE_USE_FORMS;

    // Act
    let secret_classes = secret_forms.map(|form| (form.custody_class(), form.material_kind()));
    let single_use_classes = single_use_forms.map(|form| (form.payload_kind(), form.scope()));

    // Assert
    assert_eq!(
        MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
        CredentialStoreIdentifier::MacosKeychain
    );
    const {
        assert!(!MACOS_KEYCHAIN_SYNCHRONIZABLE);
        assert!(!MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL);
        assert!(MACOS_KEYCHAIN_PERFORMS_IRREVERSIBLE_EFFECT);
        assert!(MACOS_KEYCHAIN_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE);
    }
    assert_eq!(
        MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
        WrappingKeyWidthClass::Bits256
    );
    assert_eq!(
        MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS,
        [
            WrappingKeyWidthClass::Bits256,
            WrappingKeyWidthClass::Bits512
        ]
    );
    assert_eq!(
        secret_classes,
        [
            (
                SecretCustodyClass::CustodyProtected,
                SecretMaterialKind::WrappingKey
            ),
            (
                SecretCustodyClass::CustodyProtected,
                SecretMaterialKind::WrappingKey
            ),
        ]
    );
    assert_eq!(
        single_use_classes,
        [
            (SingleUsePayloadKind::Secret, SingleUseScope::Unscoped),
            (SingleUsePayloadKind::Secret, SingleUseScope::Unscoped),
        ]
    );
    assert_eq!(
        MACOS_KEYCHAIN_SUPPORTED_OPERATIONS,
        CredentialStoreOperationKind::ALL
    );
    assert_eq!(
        MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS,
        CredentialStoreSlotRelation::ALL
    );
    assert_eq!(
        MACOS_KEYCHAIN_INNER_SELECTION_POLICY,
        CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections
    );
    assert_eq!(
        MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES,
        CredentialStoreFinalityMode::ALL
    );
    assert_eq!(
        MACOS_KEYCHAIN_CRASH_REPETITION_POLICY,
        CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId
    );
    assert_eq!(
        MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
        CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect
    );
    assert_eq!(
        MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION,
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS,
        SettlementOutcomeRecordVersion::ALL
    );
} // static_declaration_constants_match_platform_and_custody_invariants

/// Covers: IW-04, CR-07, BRANCH-DECLARE-VALID
/// Contract: declare_macos_keychain_member conforms to DeclareMacosKeychainMemberFn and returns a cohesive MacosKeychain CredentialStoreDeclaration bound to the admitted settings namespace and single holder principal.
/// Arrange: default DeclareMacosKeychainMemberParams and single-principal DeclareMacosKeychainMemberPayload via builders.
/// Act: invoke declare_macos_keychain_member through the DeclareMacosKeychainMemberFn alias.
/// Assert: returns Ok with MacosKeychain identifier, matching holder_scope, and every declared capability set equal to the static constants.
#[test]
fn declare_macos_keychain_member_returns_cohesive_declaration_for_valid_single_principal() {
    // Arrange
    let declare_fn: DeclareMacosKeychainMemberFn = declare_macos_keychain_member;
    let params = build_declare_macos_keychain_member_params(
        DeclareMacosKeychainMemberParamsOverrides::default(),
    );
    let expected_namespace = params.settings.keystore_namespace().to_owned();
    let payload = build_declare_macos_keychain_member_payload(
        DeclareMacosKeychainMemberPayloadOverrides::default(),
    );
    let expected_principals = payload.authorized_principals.clone();

    // Act
    let result = declare_fn(&DeclareMacosKeychainMemberDeps {}, params, payload);

    // Assert
    let Ok(declaration) = result else {
        panic!("valid settings and single principal must declare successfully: {result:?}");
    };
    assert_eq!(
        declaration.identifier(),
        CredentialStoreIdentifier::MacosKeychain
    );
    assert_eq!(
        declaration.holder_scope().keystore_namespace(),
        expected_namespace
    );
    assert_eq!(
        declaration.holder_scope().authorized_principals(),
        &expected_principals
    );
    assert_eq!(
        declaration.accepted_wrapping_key_widths(),
        &BTreeSet::from(MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS)
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(MACOS_KEYCHAIN_SUPPORTED_OPERATIONS)
    );
    assert_eq!(
        declaration.required_slot_relations(),
        &BTreeSet::from(MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS)
    );
    assert_eq!(
        declaration.inner_selection_policy(),
        MACOS_KEYCHAIN_INNER_SELECTION_POLICY
    );
    assert_eq!(
        declaration.performs_irreversible_effect(),
        MACOS_KEYCHAIN_PERFORMS_IRREVERSIBLE_EFFECT
    );
    assert_eq!(
        declaration.supported_finality_modes(),
        &BTreeSet::from(MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES)
    );
    assert_eq!(
        declaration.crash_repetition_policy(),
        MACOS_KEYCHAIN_CRASH_REPETITION_POLICY
    );
    assert_eq!(
        declaration.can_raise_post_admission_refusal_or_failure(),
        MACOS_KEYCHAIN_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE
    );
    assert_eq!(
        declaration.post_effect_refusal_capability(),
        MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY
    );
    assert_eq!(
        declaration.supported_outcome_record_versions(),
        &BTreeSet::from(MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS)
    );
} // declare_macos_keychain_member_returns_cohesive_declaration_for_valid_single_principal

/// Covers: IW-04, CR-07, BRANCH-DECLARE-VALID
/// Contract: declare_macos_keychain_member admits multiple distinct principals when their count equals max_authorized_principals and binds the custom namespace.
/// Arrange: MacosKeychainSettings with custom namespace and max_authorized_principals = 2, paired with two distinct principals (EvmBytes20 and ProtocolBytes64).
/// Act: invoke declare_macos_keychain_member.
/// Assert: returns Ok with holder_scope carrying the custom namespace and both principals.
#[test]
fn declare_macos_keychain_member_admits_principals_at_exact_configured_ceiling() {
    // Arrange
    let custom_namespace = "chaintorrent.macos-keychain.multi-holder".to_owned();
    let settings = build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
        keystore_namespace: Some(custom_namespace.clone()),
        max_authorized_principals: Some(2),
        ..Default::default()
    });
    let evm_principal = build_distinct_evm_principal(0x11);
    let protocol_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let principals = BTreeSet::from([evm_principal.clone(), protocol_principal.clone()]);
    let params =
        build_declare_macos_keychain_member_params(DeclareMacosKeychainMemberParamsOverrides {
            settings: Some(settings),
        });
    let payload =
        build_declare_macos_keychain_member_payload(DeclareMacosKeychainMemberPayloadOverrides {
            authorized_principals: Some(principals.clone()),
        });

    // Act
    let result = declare_macos_keychain_member(&DeclareMacosKeychainMemberDeps {}, params, payload);

    // Assert
    let Ok(declaration) = result else {
        panic!("principals at exact ceiling must succeed: {result:?}");
    };
    assert_eq!(
        declaration.holder_scope().keystore_namespace(),
        custom_namespace
    );
    assert_eq!(
        declaration.holder_scope().authorized_principals(),
        &principals
    );
    assert!(
        declaration
            .holder_scope()
            .contains_principal(&evm_principal)
    );
    assert!(
        declaration
            .holder_scope()
            .contains_principal(&protocol_principal)
    );
} // declare_macos_keychain_member_admits_principals_at_exact_configured_ceiling

/// Covers: IW-04, BRANCH-DECLARE-PRINCIPALS-EXCEED-CONFIGURED-MAX
/// Contract: declare_macos_keychain_member refuses runtime principal sets exceeding settings.max_authorized_principals() with AuthorizedPrincipalsExceedConfiguredMaximum.
/// Arrange: default settings (max_authorized_principals = 1) and a two-principal payload.
/// Act: invoke declare_macos_keychain_member.
/// Assert: returns Err(AuthorizedPrincipalsExceedConfiguredMaximum { actual_count: 2, configured_max_count: 1 }).
#[test]
fn declare_macos_keychain_member_refuses_principals_exceeding_default_max() {
    // Arrange
    let params = build_declare_macos_keychain_member_params(
        DeclareMacosKeychainMemberParamsOverrides::default(),
    );
    let principals = BTreeSet::from([
        build_distinct_evm_principal(0x21),
        build_distinct_evm_principal(0x22),
    ]);
    let payload =
        build_declare_macos_keychain_member_payload(DeclareMacosKeychainMemberPayloadOverrides {
            authorized_principals: Some(principals),
        });

    // Act
    let result = declare_macos_keychain_member(&DeclareMacosKeychainMemberDeps {}, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
                actual_count: 2,
                configured_max_count: 1,
            }
        )
    );
} // declare_macos_keychain_member_refuses_principals_exceeding_default_max

/// Covers: IW-04, BRANCH-DECLARE-PRINCIPALS-EXCEED-CONFIGURED-MAX
/// Contract: declare_macos_keychain_member enforces non-default configured max_authorized_principals ceilings ahead of holder-scope construction.
/// Arrange: settings with max_authorized_principals = 2 and a three-principal payload.
/// Act: invoke declare_macos_keychain_member.
/// Assert: returns Err(AuthorizedPrincipalsExceedConfiguredMaximum { actual_count: 3, configured_max_count: 2 }).
#[test]
fn declare_macos_keychain_member_refuses_principals_exceeding_custom_configured_max() {
    // Arrange
    let settings = build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
        max_authorized_principals: Some(2),
        ..Default::default()
    });
    let params =
        build_declare_macos_keychain_member_params(DeclareMacosKeychainMemberParamsOverrides {
            settings: Some(settings),
        });
    let principals = BTreeSet::from([
        build_distinct_evm_principal(0x31),
        build_distinct_evm_principal(0x32),
        build_distinct_evm_principal(0x33),
    ]);
    let payload =
        build_declare_macos_keychain_member_payload(DeclareMacosKeychainMemberPayloadOverrides {
            authorized_principals: Some(principals),
        });

    // Act
    let result = declare_macos_keychain_member(&DeclareMacosKeychainMemberDeps {}, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
                actual_count: 3,
                configured_max_count: 2,
            }
        )
    );
} // declare_macos_keychain_member_refuses_principals_exceeding_custom_configured_max

/// Covers: IW-04, BRANCH-DECLARE-HOLDER-SCOPE-REFUSED
/// Contract: declare_macos_keychain_member propagates port-level EmptyAuthorizedPrincipals unchanged inside PortDeclaration when authorized_principals is empty.
/// Arrange: default settings and an empty BTreeSet<PrincipalId> payload.
/// Act: invoke declare_macos_keychain_member.
/// Assert: returns Err(PortDeclaration(CredentialStoreDeclarationError::EmptyAuthorizedPrincipals)).
#[test]
fn declare_macos_keychain_member_refuses_empty_authorized_principals_via_port_declaration() {
    // Arrange
    let params = build_declare_macos_keychain_member_params(
        DeclareMacosKeychainMemberParamsOverrides::default(),
    );
    let payload =
        build_declare_macos_keychain_member_payload(DeclareMacosKeychainMemberPayloadOverrides {
            authorized_principals: Some(BTreeSet::new()),
        });

    // Act
    let result = declare_macos_keychain_member(&DeclareMacosKeychainMemberDeps {}, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(MacosKeychainDeclarationError::PortDeclaration(
            CredentialStoreDeclarationError::EmptyAuthorizedPrincipals
        ))
    );
} // declare_macos_keychain_member_refuses_empty_authorized_principals_via_port_declaration

/// Covers: CR-07, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: MacosKeychainDeclarationError is Send + Sync + 'static and formats both variants into secret-free non-empty diagnostics containing cardinality bounds or delegated port messages.
/// Arrange: AuthorizedPrincipalsExceedConfiguredMaximum and PortDeclaration(EmptyAuthorizedPrincipals) error values.
/// Act: verify Send + Sync + 'static bounds and format both variants via Display.
/// Assert: formatted messages are non-empty and include non-secret cardinality bounds or delegated port text.
#[test]
fn declaration_error_display_is_secret_free_and_thread_safe() {
    // Arrange
    fn assert_thread_safe<T: Error + Send + Sync + 'static>() {}

    let exceed_err = MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
        actual_count: 5,
        configured_max_count: 2,
    };
    let port_inner = CredentialStoreDeclarationError::EmptyAuthorizedPrincipals;
    let port_err = MacosKeychainDeclarationError::PortDeclaration(port_inner);

    // Act
    assert_thread_safe::<MacosKeychainDeclarationError>();
    let exceed_display = exceed_err.to_string();
    let port_display = port_err.to_string();
    let inner_display = port_inner.to_string();

    // Assert
    assert!(!exceed_display.is_empty());
    assert!(exceed_display.contains('5'));
    assert!(exceed_display.contains('2'));
    assert!(!port_display.is_empty());
    assert!(port_display.contains(&inner_display));
} // declaration_error_display_is_secret_free_and_thread_safe

/// Covers: IW-04, BRANCH-DECLARATION-ERROR-SOURCE
/// Contract: MacosKeychainDeclarationError::source returns None on adapter-local variants and Some(inner) downcasting to CredentialStoreDeclarationError on PortDeclaration.
/// Arrange: AuthorizedPrincipalsExceedConfiguredMaximum and PortDeclaration(EmptyAuthorizedPrincipals) error values.
/// Act: call std::error::Error::source() on each variant and downcast the returned reference.
/// Assert: adapter-local variant returns None; PortDeclaration returns Some downcasting to EmptyAuthorizedPrincipals.
#[test]
fn declaration_error_source_exposes_only_port_declaration_inner_error() {
    // Arrange
    let exceed_err = MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
        actual_count: 3,
        configured_max_count: 1,
    };
    let port_err = MacosKeychainDeclarationError::PortDeclaration(
        CredentialStoreDeclarationError::EmptyAuthorizedPrincipals,
    );

    // Act
    let exceed_source = exceed_err.source();
    let port_source = port_err
        .source()
        .and_then(|err| err.downcast_ref::<CredentialStoreDeclarationError>());

    // Assert
    assert!(exceed_source.is_none());
    assert_eq!(
        port_source,
        Some(&CredentialStoreDeclarationError::EmptyAuthorizedPrincipals)
    );
} // declaration_error_source_exposes_only_port_declaration_inner_error

/// Covers: IW-04, CR-07, BRANCH-DECLARE-VALID
/// Contract: build_macos_keychain_declaration constructs a valid MacosKeychain CredentialStoreDeclaration with default and overridden settings/principals.
/// Arrange: default overrides and custom-namespace overrides for build_macos_keychain_declaration.
/// Act: invoke build_macos_keychain_declaration with both override bundles.
/// Assert: both return valid MacosKeychain declarations matching their configured namespaces and principals.
#[test]
fn test_support_declaration_builder_produces_valid_default_and_overridden_declarations() {
    // Arrange
    let custom_namespace = "chaintorrent.macos-keychain.custom-builder".to_owned();
    let custom_settings =
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some(custom_namespace.clone()),
            ..Default::default()
        });
    let custom_principal = build_distinct_evm_principal(0x7A);
    let custom_principals = BTreeSet::from([custom_principal]);

    // Act
    let default_decl =
        build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides::default());
    let custom_decl = build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
        settings: Some(custom_settings),
        authorized_principals: Some(custom_principals.clone()),
    });

    // Assert
    assert_eq!(
        default_decl.identifier(),
        CredentialStoreIdentifier::MacosKeychain
    );
    assert_eq!(default_decl.holder_scope().authorized_principals().len(), 1);
    assert_eq!(
        custom_decl.identifier(),
        CredentialStoreIdentifier::MacosKeychain
    );
    assert_eq!(
        custom_decl.holder_scope().keystore_namespace(),
        custom_namespace
    );
    assert_eq!(
        custom_decl.holder_scope().authorized_principals(),
        &custom_principals
    );
} // test_support_declaration_builder_produces_valid_default_and_overridden_declarations
